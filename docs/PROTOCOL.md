# Goodix `27c6:55a2` 通信协议与 PSK 保护规范（证据溯源版）

> **约束说明**：本文档每一条定义均绑定可复核证据来源；状态仅使用 `静态证据` / `真机验证` / `抓包验证`。无证据项一律不写入。  
> **分析基准文件**：`re/extracted/code$GetExtractPath$/Source/3.1.57.310/Wbdi.dll`（PE32+ x86-64，SHA-256 `44dca2a619750b817b42d48dc951f106beaa51d3de128a57c64496141e54d477`，ImageBase `0x180000000`）。  
> **真机日志证据**：`proto/logs/probe-001.{txt,json}`、`proto/logs/psk_sealed.bin`、`proto/logs/diag-001.txt`、`proto/logs/diag-002.txt`、`proto/logs/bg-001.{txt,json}`、`proto/out/bg_calib.png`、`proto/out/capture_meta.json`、`proto/out/finger_01~03_sub.png`、`proto/out/nbis_dataset/capture_meta.json`、`proto/out/nbis_dataset/match_eval_report.json`、`proto/logs/resume-001.json`。


> **发布版说明**：下文引用的 `proto/logs/*`、`proto/out/*` 等真机证据文件**不随仓库发布**——它们包含单机唯一数据（传感器 OTP、由 PSK 派生的 PMK HMAC、DPAPI 元数据、Windows 封装的 PSK 密文）以及指纹图像。使用者可用 `proto/gx_probe.py` / `proto/gx_capture.py` 在自己的设备上重新生成。`Wbdi.dll` 为厂商专有文件，同样不随仓库提供，文中仅引用其地址作为互操作分析依据。

---

## 1. 设备类型与本机硬件实测锁定

| 属性 | 定义 | 证据来源 | 状态 |
|---|---|---|---|
| 设备类别 | **图像型（Image Sensor）+ TLS-PSK 加密通道**（非 Match-on-Chip） | `WbdiUsb.inf` L82–L84；`Wbdi.dll` `_FpMcuGetImage` (`0x18005535a`)、`MilanFSerMcuGetImage` (`0x180062990`)、`_RecvTlsPackage` (`0x1800af100`)；`proto/logs/bg-001.json` 实测采得完整 14,788B 加密图像并校验通过 | `真机验证` |
| USB VID:PID 与端点 | `27c6:55a2`，Interface 0 (`bInterfaceClass=0xFF`)，`EP 0x01 OUT` (Bulk, 512B)、`EP 0x82 IN` (Bulk, 512B) | 本机 `lsusb -v -d 27c6:55a2`；`WbdiUsb.inf` L17；`proto/logs/bg-001.txt` | `真机验证` |
| 本机 MCU 平台 | **Realtek 安全 MCU（`RTSEC`）**，对应 `Wbdi.dll` 中 `realtek.c` / `PresetPskReadR` / `PresetPskIsValidR` 分支（非 Geneva `GM168SEC`）；内嵌 PolarSSL/mbedTLS `1.3.16` | `proto/logs/probe-001.txt`（`0xE4` 8B Realtek 分支读出 32B HMAC 与 324B 密文）；`Wbdi.dll` 字符串 `"platform is realtek"` @ `0x1801233b8`、`"1.3.16"` @ `0x180173c30` | `真机验证` |
| 本机真实传感器型号与尺寸 | **`GF3206`**（Milan-G / `milang.c`，**Chip ID `0x2208`**，`stype = 2`，物理采集 `176 × 54`，转置输出 **`54 × 176`**，**12-bit** 灰度像素，单帧密文解包后 **`14,788` 字节 = `0x39C4`** = `14,784` 像素打包字节 + `4` 字节 CRC32；FDT 基线 **20 字节 / 10 区域**；OTP **32 字节**） | `Wbdi.dll` 传感器表 @ `0x18022d940` 索引 `[3]`（`obj=0x18022e960`、`info=0x18022e670`、`vtab=0x18022e850`：`name="GF3206"`、`chip_id=0x2208`、`stype=2`、`raw_rows=176`、`active_cols=54`、`fdt_len=20`、`otp_len=32`）；`proto/logs/diag-001.txt` & `bg-001.json` 实测 `0x82` 读 `0x0000` 返回 `08a40022` → 字交换 `a4082200` (`u32_le >> 8 == 0x2208`) | `真机验证` |
| 本机固件版本（动态前缀） | 上电默认返回 **`GF3208_RTSEC_APP_10052`**；经 `0x90` 下发 `GF3206` 256B 配置（字节 0 = `0x30`）后，MCU 动态切换返回 **`GF3206_RTSEC_APP_10052`** | `proto/logs/probe-001.txt`（未配置前 `0xA8` = `GF3208_RTSEC_APP_10052`）；`proto/logs/diag-002.txt`（`0x90` 下发 GF3206 配置前 `GF3208_RTSEC_APP_10052` → 下发后立即变为 `GF3206_RTSEC_APP_10052`）；`proto/logs/bg-001.txt` | `真机验证` |
| 本机传感器 OTP（32B） | 32 字节，**每台机器唯一，发布版不公开**；派生只用到字节 `0x16`/`0x17`（本机为 `fa 05` → `tcode = 0x0100`，`diff = 0x0019`） | `proto/logs/probe-001.txt`；`proto/logs/bg-001.json`；`Wbdi.dll` `_MilanFSerGetTcodeAndDiffFromOtp` @ `0x180061810` | `真机验证` |

> **关键勘误记录**：MCU 上电未下发配置时 `0xA8` 默认回报 `GF3208_RTSEC_APP_10052`，不可仅凭 `0xA8` 字符串判定芯片型号；必须以 `0xA2` 复位后 `0x82` 读取 `0x0000` 所得真实 Chip ID（`0x2208` = `GF3206`）为准。向本机错发 `GF3208` 配置（模式寄存器 `0x0120`）会导致 `0x36` 返回全零、`0x20` 超时；改发 `GF3206` 配置（模式寄存器 `0x012A`）+ `0xC4` 后首次即全链路通过（见 `proto/logs/diag-002.txt`）。

---

## 2. USB 传输层与帧格式（Geneva 与 Realtek 共用同一套底层封包）

### 2.1 USB Bulk 写分片

| 名称 | 定义 | 方向/端点 | 证据来源 | 状态 |
|---|---|---|---|---|
| 写出分片大小 | 按 **64 字节（`0x40`）** 切片写入，不足 64 字节末尾补 `0x00` | OUT `0x01` | `Wbdi.dll` `McuWriteRaw` (`mcuimpl.c`) @ `0x1800a74de`–`0x1800a75e7`；`realtek.c` `WriteCmd` @ `0x1800aa5bf` 调用 `0x1800a7400`；`proto/logs/bg-001.txt` | `真机验证` |

### 2.2 外层传输包头（4 字节）

| 偏移 | 字段 | 定义 | 证据来源 | 状态 |
|---|---|---|---|---|
| `0` | `pack_flags` | 高 4 位为包类型：`(byte[0] >> 4) & 0x0F` 为 `0xA`（普通命令/响应，发出 `0xA0`）或 `0xB`（TLS 包：`0xB0` 握手、`0xB2` 加密数据，由 `(byte[0] >> 1) & 1` 区分） | `Wbdi.dll` `_CheckPackageHeader` @ `0x18009b1e0`、包头构造 @ `0x18009b2f0`、`realtek.c` `WriteTls` @ `0x1800aa290`、`WriteCmd` @ `0x1800aa4fa`、`_RecvPackage` @ `0x1800aebc0`、`_RecvTlsPackage` @ `0x1800af15f`；`proto/logs/bg-001.json` | `真机验证` |
| `1..2` | `payload_len` | `uint16_le`，外层负载字节数（不含这 4 字节头） | `Wbdi.dll` @ `0x18009b333`、`0x18009b864`；`proto/logs/bg-001.json` | `真机验证` |
| `3` | `hdr_checksum` | `(byte[0] + byte[1] + byte[2]) & 0xFF` | `Wbdi.dll` @ `0x18009b25b`–`0x18009b296`、`0x18009b33c`–`0x18009b368`；`proto/logs/bg-001.json` | `真机验证` |

### 2.3 普通命令帧（`pack_flags = 0xA0`）

| 偏移（相对整包） | 字段 | 定义 | 证据来源 | 状态 |
|---|---|---|---|---|
| `0..3` | `outer_hdr` | `[0xA0, (N+4) & 0xFF, (N+4) >> 8, hdr_sum]`，`N` 为命令数据长度 | `Wbdi.dll` `realtek.c` `WriteCmd` @ `0x1800aa4fa`、`geneva.c` `SendCmd` @ `0x180097d1c`；`proto/logs/bg-001.json` | `真机验证` |
| `4` | `cmd` | 1 字节命令码（接收端按 `byte[4] & 0xFE` 解析） | `Wbdi.dll` `realtek.c` @ `0x1800aa50d`、`_RecvPackage` @ `0x18009b92e`；`proto/logs/bg-001.json` | `真机验证` |
| `5..6` | `cmd_len` | `uint16_le(N + 1)`（含末尾 1 字节校验和） | `Wbdi.dll` `realtek.c` @ `0x1800aa516`–`0x1800aa555`；`proto/logs/bg-001.json` | `真机验证` |
| `7 .. 7+N-1` | `data` | `N` 字节命令参数/响应体 | `Wbdi.dll` `realtek.c` @ `0x1800aa559`–`0x1800aa580`；`proto/logs/bg-001.json` | `真机验证` |
| `7+N` | `checksum` | 发送端：`init = (cmd + (cmd_len & 0xFF) + (cmd_len >> 8)) & 0xFF`，`checksum = (0xAA - (init + sum(data))) & 0xFF`（不启用校验时填 `0x88`）；接收端：末字节为 `0x88` 直接通过，否则校验 `(0xAA - (init + sum(data_with_csum))) & 0xFF == 0`；`(cmd >> 4) == 2` 跳过普通校验 | `Wbdi.dll` `CalcChecksum` @ `0x1800a3340`–`0x1800a33ae`、`realtek.c` @ `0x1800aa4c0` / `0x1800aeff4`；`proto/logs/bg-001.json` | `真机验证` |

### 2.4 TLS 传输帧（`pack_flags = 0xB0` / `0xB2`）

| 名称 | 定义 | 方向/端点 | 证据来源 | 状态 |
|---|---|---|---|---|
| 宿主机发往 MCU (`WriteTls`) | 4 字节外层头 `pack_flags = 0xB0`（`r8b = 0x0B`）、`len = tls_bytes_len`、`hdr_sum`，后接原始 TLS 记录字节 | OUT `0x01` | `Wbdi.dll` `realtek.c` `WriteTls` @ `0x1800aa25c`–`0x1800aa2a8`；`proto/logs/diag-002.txt` & `bg-001.json`（实测 `rx=4, tx=2` 握手通过） | `真机验证` |
| MCU 发往宿主机 — 握手包 (`0xB0`, `(flags>>1)&1 == 0`) | 跳过 4 字节外层头，将 `packet[4 : 4+payload_len]` 直接送入 TLS 接收缓冲 | IN `0x82` | `Wbdi.dll` `realtek.c` `_RecvTlsPackage` @ `0x1800af1ad`–`0x1800af1da`；`proto/logs/bg-001.json` | `真机验证` |
| MCU 发往宿主机 — 加密数据包 (`0xB2`, `(flags>>1)&1 == 1`) | 外层头后含 9 字节子头（`packet[5]` 为内层 `cmd`，`packet[8..13]` 5 字节子头，实测 `0000000000`），将 `packet[13 : 13 + payload_len - 9]`（实测单帧 14,853B 密文）送入 TLS 解密得 14,788B 明文 | IN `0x82` | `Wbdi.dll` `realtek.c` `_RecvTlsPackage` @ `0x1800af145`–`0x1800af1ab`；`proto/logs/diag-002.txt`（`pkt#1: pack_flags=0xb2, inner_cmd=0x20, subhdr=0000000000, cipher_len=14853` → 明文 `14788B`） | `真机验证` |

---

## 3. MCU 与 GF3206 传感器命令表

| 命令名称 | `cmd` 值 | 方向 | 负载与响应格式 | 证据来源 | 状态 |
|---|---|---|---|---|---|
| `McuParseMsg` (ACK) | `0xB0` | IN `0x82` | MCU 对每条命令先发 ACK：`payload[0]` = 被确认 `cmd`，`payload[1]` bit 0 (`0x01`) = 成功，bit 1 (`0x02`) = `has_no_config`（未下发配置时返回 `XX 03`，已下发后返回 `XX 01`） | `Wbdi.dll` `mcuimpl.c` `McuParseMsg` @ `0x1800a4a80`–`0x1800a4bf0`；`proto/logs/probe-001.txt`、`bg-001.json` | `真机验证` |
| `McuGetFirmwareVersion` | `0xA8` | OUT/IN | 请求：`[0x00, 0x00]`；响应：以 `\0` 结尾 ASCII 字符串（上电默认 `GF3208_RTSEC_APP_10052`，下发 `GF3206` 配置后变为 `GF3206_RTSEC_APP_10052`） | `Wbdi.dll` `mcuimpl.c` @ `0x1800a3b20`–`0x1800a3c5f`；`proto/logs/diag-002.txt`、`bg-001.json` | `真机验证` |
| `PresetPskReadR`（Realtek） | `0xE4` | OUT/IN | 请求（8B）：`struct.pack("<II", flag, 0)`；响应：`resp[0]` = status（0 成功）、`resp[1:5]` = `uint32_le ret_flag`、`resp[5:9]` = `uint32_le ret_len`、`resp[9:9+ret_len]` = 数据字节 | `Wbdi.dll` `realtek.c` `PresetPskReadR` @ `0x1800ad4b0`–`0x1800ad902`；`pskunify.c` `PresetPskReadSpecDataR` @ `0x18003f480`–`0x18003f7ce`；`proto/logs/probe-001.txt` | `真机验证` |
| `PresetPskWriteR`（**严禁使用**） | `0xE0` | OUT/IN | 写入 MCU Flash 预设 PSK（会破坏双系统 Windows Hello 配对，本驱动全流程禁用） | `Wbdi.dll` `realtek.c` @ `0x1800adc42` | `静态证据` |
| `FpMcuResetFingerPrint` | `0xA2` | OUT/IN | 请求（2B）：`[0x05, 0x14]`（bit0=sensor soft reset + bit2=wait IRQ，delay=20ms；**严禁置位 bit1 `0x02` `soft_reset_mcu`**）；响应（3B）：`[ok, num_lo, num_hi]`（实测 `01 00 04`，`ok=1, number=1024`） | `Wbdi.dll` `fpmcucmd.c` @ `0x18005469d`–`0x18005470c`；`proto/logs/diag-001.txt`、`bg-001.json` | `真机验证` |
| `_FpMcuReadRegister` | `0x82` | OUT/IN | 请求（5B）：`[0x00, addr_lo, addr_hi, len_lo, len_hi]`；响应按 16-bit 字交换（`0x1800551f0`）。读 Chip ID 时 `addr=0x0000, len=4`，实测 `raw=08a40022` → `swap=a4082200` → `u32_le >> 8 = 0x2208` (`GF3206`) | `Wbdi.dll` `_FpMcuReadRegister` @ `0x180055400`、`_McuReadRegister` @ `0x1800a9a00`、字交换 @ `0x1800551f0`、Chip ID 比较 @ `0x18009ca93`；`proto/logs/diag-001.txt`、`bg-001.json` | `真机验证` |
| `_FpMcuWriteRegister` | `0x80` | OUT/IN | 写传感器寄存器 | `Wbdi.dll` `fpmcucmd.c` @ `0x180055bbb` | `静态证据` |
| `FpMcuGetOtp` | `0xA6` | OUT/IN | 请求：`[0x00, 0x00]`；响应：32 字节传感器 OTP 校准数据 | `Wbdi.dll` `fpmcucmd.c` @ `0x180054450`；`proto/logs/probe-001.txt`、`bg-001.json` | `真机验证` |
| `_McuReqTlsConnection` | `0xD0` | OUT/IN | 请求（2B）：`[0x00, 0x00]`（勘误：旧版误写为空负载；`0x1800a9ccb` 处 `r9d = 2` 为负载长度，`proto/goodix_tls.py` 真机实发 `00 00`），收 `ACK=d001` 后 MCU 经 `0xB0` 包发起 TLS 1.2 PSK ClientHello | `Wbdi.dll` `mcuimpl.c` @ `0x1800a9ccb`–`0x1800a9cdf`（`re/notes/fdt-tls-cmds.txt` L307–L314）；`proto/goodix_tls.py`；`proto/logs/diag-002.txt`、`bg-001.json` | `真机验证` |
| `FpMcuDownloadChipConfig` | `0x90` | OUT/IN | 下发 256 字节 OTP 修补后的 `GF3206` 芯片配置表；响应（2B）：`01 00`（`ok=1`），随后 `0xA8` 返回 `GF3206_RTSEC_APP_10052` | `Wbdi.dll` `fpmcucmd.c` @ `0x18005422f`、`milang.c` `GetChipConfig` @ `0x180067bf0`；`proto/logs/diag-002.txt`、`bg-001.json` | `真机验证` |
| `McuSetDrvState` | `0xC4` | OUT/IN | `Start()` 紧接 `0x90` 后调用；请求（2B）：`[0x01, 0x00]`（启用驱动态），仅返回 `ACK=c401` 无附加数据帧 | `Wbdi.dll` `Start()` @ `0x180085527`（检查全局标志 `0x180226800 == 1`）、`McuSetDrvState` @ `0x1800a5ee0`；`proto/logs/diag-002.txt`、`bg-001.json` | `真机验证` |
| `_FpMcuSwitchToFdtMode` (Manual) | `0x36` | OUT/IN | `cmd = 0x30 \| (3 << 1)`；请求（22B）：`[0x0D, 0x01]` + 20B FDT 初始基线；响应（24B）：`uint16_le irq_status` + `uint16_le touch_flag` + 20B 实测 FDT 基线（实测 `irq=0x0180, touch=0x0000`，10 区域全非零） | `Wbdi.dll` `fpmcucmd.c` @ `0x180054b40`、`0x18005594c`、`McuParseFdt` @ `0x1800a44ef`；`proto/logs/diag-002.txt`、`bg-001.json` | `真机验证` |
| `_FpMcuSwitchToFdtMode` (Down / Up) | `0x32` / `0x34` | OUT/IN | `0x32` = FDT Down (`mode=1`，请求 `[0x0C, 0x01]` + 20B Down 基线；实测 `ACK=3201`，手指按下后返回 24B，`irq=0x0002`，`touch_flag=0x00ef/0x03fc/0x03ff`)；`0x34` = FDT Up (`mode=2`，请求 `[0x0E, 0x01]` + 20B Up 基线；实测 `ACK=3401`，手指抬起后返回 24B，`irq=0x0200, touch=0x0000`) | `Wbdi.dll` `fpmcucmd.c` @ `0x180054d28`、`0x18005594c`–`0x1800559f4`；Down/Up 基线计算 @ `0x1800614b0`、`0x180061520`；`proto/out/capture_meta.json`（G5 连续 3 帧按压/抬起全部成功） | `真机验证` |
| `_FpMcuGetImage` | `0x20` | OUT/IN | 请求（2B）：`[0x01, 0x00]`；收 `ACK=2001` 后 MCU 经 `0xB2` 加密返回 14,788B 明文（14,784B 打包像素 + 4B 字交换 MPEG-2 CRC32） | `Wbdi.dll` `fpmcucmd.c` @ `0x18005535a`、`milanfsermcu.c` `MilanFSerMcuGetImage` @ `0x180062990`；`proto/logs/diag-002.txt`、`bg-001.json` | `真机验证` |
| `FpMcuSwitchToIdleMode` | `0x70` | OUT/IN | 请求（2B）：`[0x14, 0x00]`；仅返回 `ACK=7001` | `Wbdi.dll` `fpmcucmd.c` @ `0x180054e7e`–`0x180054ecf`；`proto/logs/bg-001.json` | `真机验证` |
| `SwitchToSleepMode`（Realtek） | `0x92` | OUT/IN | Realtek 平台进入休眠模式（区别于通用/STM32 的 `0x60`） | `Wbdi.dll` `realtek.c` `SwitchToSleepMode` @ `0x1800acf74` | `静态证据` |

---

## 4. GF3206 传感器配置、FDT 与图像解码格式

| 项目 | 定义 | 证据来源 | 状态 |
|---|---|---|---|
| 像素尺寸、位深与采样包长 | 物理行 `176` (`0xB0`) × 每行打包 `84B`（解包 56 列，取前 **54** 有效列）→ 转置输出 **高 `54` (`0x36`) × 宽 `176` (`0xB0`)**，每像素 **12-bit**；单帧加密明文 **`14,788` 字节 (`0x39C4`)** = `176 × 84 = 14,784B` + 末尾 `4B` 16-bit 字交换 MPEG-2 CRC32 | `Wbdi.dll` `GF3206` 描述表 @ `0x18022e670`、`milang.c` `GetImageSampleSize` @ `0x180067b73` (`0x39C4`)、`CRC32` @ `0x1800c73d0`；`proto/logs/bg-001.json`（实测解密 14,788B，`CRC32=0xec60a918` 精确匹配） | `真机验证` |
| 12-bit 像素解包、裁切与转置 | 1) 按顺序行遍历 176 行（`stype=2` 调 `0x1800562d0(arg5=0)`），每行 14 组 × 6 字节按 `0x180055c20` 解为 56 列：`p0 = ((b[0] & 0x0F) << 8) + b[1]`、`p1 = (b[3] << 4) + (b[0] >> 4)`、`p2 = ((b[5] & 0x0F) << 8) + b[2]`、`p3 = (b[4] << 4) + (b[5] >> 4)`；2) 裁切前 54 列得 `(176, 54)`；3) 调用 `0x180056da0(tmp, out, 176, 54)` 转置为 **`(54, 176)`** | `Wbdi.dll` `ImageRestructInterface` `stype=2` 分支 @ `0x18005628c` → `0x18005600a`、行解包 @ `0x1800562d0` & `0x180055c20`、转置 @ `0x180056da0`；`proto/out/bg_calib.png`（确认第 0/53 行与第 0/175 列为 1 像素硬件零值保护边框，有效成像区 `[1:53, 1:175]` = `52 × 174`） | `真机验证` |
| 256 字节 GF3206 配置表与 OTP 修补 | 原始模板位于 `Wbdi.dll` @ `0x18022e6d0`（byte 0 = `0x30`，模式寄存器 `0x012A`）；`milang.c` `GetChipConfig` (`0x180067bf0`) 先调 `_MilanFSerGetTcodeAndDiffFromOtp` (`0x180061810`) 从 32B OTP 提取 `tcode`/`diff`（本机 `0x0100`/`0x0019`），经 `_MilanFSerModifyImageTcode` (`0x180062000`，写 sec4 `[0xE5..0xFD)` 寄存器 `0x005C = 0x0100`) 与 `_MilanFSerModifyFdtDelta` (`0x180061c30`，写 sec2 `[0x9D..0xC9)` 寄存器 `0x0082 = 0x1980`)，最后由 `0x1800520d0(cfg, 127)` 将 16-bit 校验写入 `cfg[0xFE..0xFF]`（本机实测 `0x58e5`） | `Wbdi.dll` `milang.c` @ `0x180067bf0`、模板 @ `0x18022e6d0`；`proto/logs/diag-002.txt`（回读寄存器实证：`0x0082=0x1980, 0x005c=0x0100, 0x0084=0xb280, 0x00ca=0x0006, 0x00ba=0x8000`） | `真机验证` |
| FDT 20 字节基线布局 | 10 个感测区域 × 2B（`area_mask` 全选回退值 `0x03FF`）；`0x36` 下发 20B 初始基线返回 24B（4B 头 + 20B 实测值）；Down/Up 阈值偏移分别由 `0x1800614b0`（基线调整）与 `0x180061520` 计算，实测按压触发 `touch_flag` 落在 10-bit 掩码 `0x00ef..0x03ff` | `Wbdi.dll` `GF3206` 描述表 @ `0x18022e670` (`fdt_len=20`)、`McuParseFdt` @ `0x1800a44ef`；`proto/logs/bg-001.json`、`proto/out/capture_meta.json` | `真机验证` |
| 背景减法极性与图像特征 | 手指脊线接触电容板导致 12-bit ADC 计数**降低**（空载均值 `2647`，按压均值 `1988–2143`）：`bg - img` 为正值表示脊线（亮脊暗谷），`img - bg`（反相）为暗脊亮谷（标准灰度指纹极性，脊线与汗孔清晰可辨）；实测单帧采集耗时 `47.1–48.5 ms`。注意：有效去边区域为 `52 × 174`，若在 `libfprint` 中调用 `fpi_image_resize`（内部使用 `pixman`），宽度须为 4 的倍数（如 `172` 或 `176`，`174` 会触发 pixman 行步长断言） | `proto/out/capture_meta.json`、`proto/out/finger_01~03_sub.png`、`proto/out/finger_01_sub_inv.png`；本机 `libfprint-2.so.2` (`1.95.1+tod1`) 实测 | `真机验证` |

---

## 5. TLS-PSK 会话参数

| 参数 | 定义 | 证据来源 | 状态 |
|---|---|---|---|
| 通信角色 | **宿主机（PC）= TLS Server**，**指纹模块 MCU = TLS Client** | `Wbdi.dll` `sectls.c` `tls_server_init` @ `0x1800099e4`；`mcuimpl.c` @ `0x1801db000`；`proto/logs/bg-001.json` | `真机验证` |
| 协议版本与选项 | **TLS 1.2**（min = 3.3, max = 3.3），服务端需设置 **`ssl.OP_NO_TICKET`** 以兼容 MCU 端 PolarSSL `1.3.16`（ClientHello 无扩展）；实测 `rx=4, tx=2` 无 Alert 握手完成 | `Wbdi.dll` `sectls.c` @ `0x1800096e7` (`0x03030303`)；`proto/logs/diag-002.txt` & `bg-001.json` | `真机验证` |
| 加密套件 | **`TLS_PSK_WITH_AES_128_CBC_SHA256` (`0x00AE`)**（OpenSSL 3.5 字符串 `PSK-AES128-CBC-SHA256:@SECLEVEL=0`） | `Wbdi.dll` `sectls.c` @ `0x1800096d4` (`0xae`)、字符串 @ `0x180214290`；`proto/logs/bg-001.json` | `真机验证` |
| PSK Identity | **`"Client_identity"`**（15 字节 `0x0F`） | `Wbdi.dll` `sectls.c` @ `0x1800096aa`–`0x1800096cf`、字符串 @ `0x18020fca0`；`proto/logs/bg-001.json` | `真机验证` |
| PSK 长度 | **32 字节（`0x20`）** | `Wbdi.dll` `pskunify.c` `PresetPskIsValidR` @ `0x18003ec43`；`proto/verify_psk.py` & `bg-001.json` | `真机验证` |

---

## 6. Windows 侧 PSK 存储、DPAPI 封装与 Realtek PMK HMAC 校验

| 项目 | 定义 | 证据来源 | 状态 |
|---|---|---|---|
| 密文存储位置 | **直接存于 MCU Flash**，Realtek `0xE4` Tag = **`0xBB010002`**，实测读出 **324 字节** Windows DPAPI Blob（保存于 `proto/logs/psk_sealed.bin`） | `Wbdi.dll` `PresetPskIsValidR` @ `0x18003ebb1`；`proto/logs/probe-001.txt` | `真机验证` |
| DPAPI 封装头（实测解析） | MasterKey GUID = **`<每台机器唯一，发布版已移除>`**；`flags = 0x00000000`（绑定 UMDF 宿主机进程账户上下文，Windows 默认为 **`NT AUTHORITY\LOCAL SERVICE`**）；Description = **`"This is the description string."`**；`pOptionalEntropy = NULL`；加密算法 `0x6610` (`CALG_AES_256`)，摘要算法 `0x800E` (`CALG_SHA_512`) | `Wbdi.dll` `GfSealData` @ `0x18003e108`–`0x18003e12b`、`GfUnsealData` @ `0x18003e2cd`–`0x18003e2ee`；`proto/logs/psk_sealed.bin` 实测解析；Windows 侧 `export-psk.ps1` 成功解出 32B PSK | `真机验证` |
| Realtek PMK 派生 (`CalculatePmk`) | 构造 68 字节 `raw_pmk = b"\x00\x20" + b"\x00"*32 + b"\x00\x20" + psk_32`，计算 `SHA-256(raw_pmk)`（32B），后补 32 个 `0x00` 得 64 字节 `pmk_64` | `Wbdi.dll` `pskunify.c` `CalculatePmk` @ `0x18003d5b0`–`0x18003d78c`；`proto/verify_psk.py` 实测通过 | `真机验证` |
| Realtek 摘要校验 (`PresetPskIsValidR`) | `HMAC-SHA256(key=pmk_64, msg=bytes(range(64, 0, -1)))` 必须严格等于 MCU Tag **`0xBB020007`** 返回的 32 字节：**`<32 字节，由各机 PSK 派生，发布版已移除>`** | `Wbdi.dll` `PresetPskIsValidR` @ `0x18003ed20`–`0x18003ee44`、`SecHmacSha256` @ `0x180006da0`–`0x180006ef0`；`proto/logs/probe-001.txt`、`proto/verify_psk.py` | `真机验证` |

---

## 7. M3 实测初始化与背景采样序列（零持久化写入，保护双系统 Windows Hello）

以下 10 步序列已在 `proto/gx_capture.py --bg-only`（日志 `proto/logs/bg-001.json`）一次通过，全过程不使用任何持久化写命令（`0xA4` / `0xE0` / `0xF0` / `0xF4` / `0xF8` / `0xAE` / `0xA2 bit1`）：

1. 打开 `27c6:55a2` 并排空残留 IN 缓冲。
2. `0xA8` 读取初始固件字符串。
3. `0xA2`（`05 14`）传感器软复位（`ok=1, number=1024`）。
4. `0x82`（`00 00 00 04 00`）读取寄存器 `0x0000`，16-bit 字交换后校验 `u32_le >> 8 == 0x2208`（`GF3206`）。
5. `0xA6` 读取 32B OTP，计算 `tcode=0x0100, diff=0x0019`，生成 OTP 修补后的 256B `GF3206` 配置（`cfg_csum=0x58e5`）。
6. `0xD0` 发起 TLS 1.2 PSK 握手（`PSK-AES128-CBC-SHA256:@SECLEVEL=0`、`OP_NO_TICKET`、`"Client_identity"`，`rx=4, tx=2`）。
7. `0x90` 下发 256B `GF3206` 配置（`reply=0100`），随后 `0xA8` 确认 MCU 切换为 `GF3206_RTSEC_APP_10052`。
8. `0xC4`（`01 00`）设置驱动运行状态（`ACK=c401`）。
9. `0x36`（`0d 01` + 20B 初始基线）采样 FDT 手动基线，收到 24B（`irq=0x0180, touch=0x0000` + 20B 基线）。
10. `0x20`（`01 00`）经 `0xB2` 采集一帧 14,788B 背景校准帧，MPEG-2 CRC32 通过，解包并转置为 `54 × 176`（`proto/out/bg_calib.png`），最后发 `0x70`（`14 00`）回到 Idle 模式。

---

## 8. M3 稳定性验收与离线识别率评估（NBIS vs SIGFM）

| 评估项 | 实测结果与结论 | 证据来源 | 状态 |
|---|---|---|---|
| 28× 连续采图稳定性（超额满足 ≥10× 门禁） | 单次 USB/TLS 会话连续完成 **28 帧**（`8 enroll + 10 genuine + 10 impostor`）`0x32 -> 0x20 -> 0x34` 循环：**`28/28` MPEG-2 CRC32 PASS**，单帧采图延迟 **`47.3–48.7 ms`**（中位 **`47.7 ms`**），零超时/零丢帧，会话结束 `0x70` 正常回到 Idle（`ACK=7001`） | `proto/out/nbis_dataset/capture_meta.json` | `真机验证` |
| 系统 `libfprint` NBIS（`mindtct` + `bozorth3`） | 直接调用本机 `/usr/lib/x86_64-linux-gnu/libfprint-2.so.2` (`1.95.1+tod1`) + `libfprint-2-tod.so.1`（裁剪 `52 × 172`）：8 帧 `enroll` 细节特征点数仅为 `[1, 4, 1, 1, 0, 1, 1, 1]`；10 帧 `genuine` 最高分全部为 **`[0, 0, 0, 0, 0, 0, 0, 0, 0, 0]`**，10 帧 `impostor` 全部为 `[0]*10`（**`FRR = 100.0%`**）。结论：**NBIS 不适配 `GF3206` 窄条形传感器** | `proto/gx_match_eval.py`；`proto/out/nbis_dataset/match_eval_report.json` | `真机验证` |
| SIGFM（`1× 52 × 174`，OpenCV SIFT + 刚体几何一致性） | 忠实移植自 `re/upstream/libfprint-goodixtls` 分支 `remotes/origin/0x00002a/libfprint-sigfm:libfprint/sigfm/sigfm.cpp`（SIFT + Lowe 0.75 + 边长/角度 5% 一致性）：8 帧 `enroll` 关键点数 `137–277`；10 帧 `genuine` 最高分 **`[1488584, 1448300, 2598335, 3722719, 5604005, 5257655, 3100101, 0, 1619, 9422]`**（9/10 一次命中，仅 `genuine_08` 落在 8 帧录入未覆盖的指腹边缘区域）；10 帧 `impostor` 全部为 **`[0, 0, 0, 0, 0, 0, 0, 0, 0, 0]`**（**`FAR = 0.0%`、`FRR = 10.0%`**）。对比 `2× 104 × 348`（同为 9/10 vs 0/10），推荐 **`1× 52 × 174`**（SIFT 像素量少 4×） | `proto/gx_match_eval.py`；`proto/out/nbis_dataset/match_eval_report.json`；`proto/out/nbis_dataset/genuine_08_sub.png` | `真机验证` |
| M4 推荐驱动架构与参数 | 保持 **纯 `libfprint-2-tod1` `.so` 插件**（避免替换系统 `libfprint-2.so.2`）：继承 `FpDevice`（非 `FpImageDevice`）+ 使用 `FPI_PRINT_RAW`（`fpi-data` GVariant 持久化 SIGFM 描述子）+ 内嵌 `sigfm.cpp`（链接 Ubuntu `libopencv-dev` `4.10.0+dfsg-7ubuntu5`）；在 `sigfm_match_score` 中达到阈值即**提前退出**避免 `O(N^4)` 长尾耗时。推荐参数：**`sigfm_threshold = 25`**（位于 `0` 与 `1619` 的巨大安全间隔内）、**`nr_enroll_stages = 15`**（提升指腹全区域覆盖率以压低 FRR） | `re/upstream/libfprint-1.95.1+tod1/libfprint/fpi-print.c`；`re/upstream/libfprint-goodixtls` `sigfm.cpp`；`proto/out/nbis_dataset/match_eval_report.json` | `静态证据` + `真机验证` |

---

## 9. `deep` 休眠唤醒真机预演与 M4/M5 恢复要求

| 观察项 | 实测结果与工程要求 | 证据来源 | 状态 |
|---|---|---|---|
| `deep` 休眠唤醒后设备与 MCU 状态 | 本机 `Lenovo XiaoXin-15ARE 2020`（`/sys/power/mem_sleep = [deep]`）完成 1 次挂起/唤醒后，`27c6:55a2` 无需重新插拔即可直接枚举打开（排空残留 IN 分片 `0`）；下发配置前 `0xA8` 返回 **`GF3206_RTSEC_APP_10052`**（`ACK=a801`，`has_no_config = 0`，表明本机待机供电下 MCU 保留了 RAM 配置） | `proto/logs/resume-001.json` | `真机验证` |
| 唤醒后幂等 10 步重初始化与单帧采图 | 唤醒后直接执行完整 10 步初始化（`0xA2` 传感器软复位 → 5B `0x82` 验 `0x2208` → `0xA6` OTP → `0xD0` TLS 1.2 PSK `rx=4, tx=2` → `0x90` GF3206 配置 → `0xC4` SetDrvState(1) → `0x36` FDT Manual → `0x20` 背景帧 `CRC32=PASS`）与实时单帧按压采图（`0x32` `touch_flag=0x03ff` → `0x20` 耗时 `47.5 ms` `CRC32=PASS` → `0x34` FDT Up → `0x70` Idle `ACK=7001`），一次全部通过 | `proto/logs/resume-001.json` | `真机验证` |
| M4/M5 休眠恢复实现要求 | C 驱动 `open`/`activate` 路径（以及 M5 可选的 `systemd-sleep` 钩子在唤醒后重启 `fprintd` / 触发重新打开）必须**同时兼容**上电/断电冷启动态（`0xA8` = `GF3208_RTSEC_APP_*`、`ACK=XX03`）与待机保留态（`0xA8` = `GF3206_RTSEC_APP_*`、`ACK=XX01`），每次唤醒后统一幂等执行上述 10 步序列重建 TLS 1.2 PSK 会话、重发 256B GF3206 配置、发送 `0xC4` 并刷新 FDT 基线与背景校准帧；全程严禁触碰 MCU Flash 或发送 `0xA2 bit1` 复位 MCU | `proto/logs/diag-002.txt`、`proto/logs/resume-001.json` | `真机验证` |

---

## 10. M4/M5 C 驱动实测补充（`driver/`，`libfprint-2-tod-1-goodix55a2.so`）

| 观察项 | 实测结果 | 证据来源 | 状态 |
|---|---|---|---|
| C 实现与 Python 参考一致性 | 帧编码 12 条命令、OTP 修补配置（`0x58e5`）、MPEG-2 CRC32、12-bit 解包、FDT Down/Up 基线、预处理（与 numpy 逐像素一致）全部比对通过；C++ SIGFM 在 M3 数据集上 20 个分数与 `match_eval_report.json` **完全一致** | `driver/tests/test_proto.c`（夹具由 `driver/tests/gen_fixtures.py` 调用 `proto/*.py` 生成，纯合成数据）；`driver/tests/sigfm_eval.cpp` | `真机验证`（数据）|
| 10 步初始化耗时与可重复性 | C 驱动完整初始化 **349–359 ms**，TLS `rx=4, tx=2`；同一会话内反复执行（每次录入/验证前各一次）均成功 | `proto/logs/m4-bench-001.txt` §A、§C | `真机验证` |
| `0x70` 打断挂起中的 `0x32` | FDT Down 等待中（已收 `ACK=3201`、未收触发回复）直接发 `0x70 [14 00]`，MCU 正常回 `ACK=7001`（§C `Sensor back to idle after error`），下一轮初始化排空到 0 个残留包（§A `Drained 0 stale IN transfers`） | `proto/logs/m4-bench-001.txt` §A、§C | `真机验证` |
| `0x36` 回复 `touch_flag` 反映静置手指 | 空传感器 `touch_flag=0x0000`（全部会话）；手指静置时 `0x03f7`，半抬起（帧均值 2049）时仍为 `0x03f7`；抬起后回到 `0x0000`。驱动以此（加上与本进程上一张干净帧的逐像素比较）判定"校准时被遮挡"，遮挡时等待抬起后重新现场采样，不复用旧背景 | `proto/logs/m4-bench-001.txt` §B | `真机验证` |
| fprintd 重复录入检查 | fprintd 1.94.5 在 `Enroll` 前以全部已存模板调用 identify（首次录入时为空图库）；驱动对空/不可用图库直接报告"无匹配"且不采图 | `journalctl -u fprintd`（`Device reported an error during identify for enroll`，修复前） | `真机验证` |
| 系统挂起期间的进行中动作 | 驱动实现 `suspend`/`resume`：取消手指等待 → `0x70` → 动作暂停；唤醒后完整重新初始化（含现场背景）并继续等待；若结果已上报则直接结束动作。锁屏等待指纹时合盖、唤醒后可直接指纹解锁 | `proto/logs/m4-bench-001.txt` §C、§D | `真机验证` |
