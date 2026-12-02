# 硬件、系统与 Windows 驱动包摸底（M1 报告，已脱敏）

更新时间：2026-12-02

---

## 1. 宿主平台与系统环境

| 项目 | 值 |
|---|---|
| 机型（DMI） | `LENOVO` / `81YR` / `Lenovo XiaoXin-15ARE 2020` |
| 操作系统 | Ubuntu 26.04.1 LTS (Resolute Raccoon) |
| 内核版本 | `7.0.0-44-generic` |
| 双系统现状 | 裸机 Windows 双系统，Windows Hello 正常工作，必须保留（目标：复用 Windows 已配对 PSK） |
| 已装 libfprint / fprintd 包 | `fprintd 1.94.5-4`、`libfprint-2-2 1:1.95.1+tod1-0ubuntu2`、`libfprint-2-tod1:amd64 1:1.95.1+tod1-0ubuntu2`、`libpam-fprintd:amd64 1.94.5-4` |
| TOD 加载目录与入口符号 | `/usr/lib/x86_64-linux-gnu/libfprint-2/tod-1`（当前目录尚不存在），入口符号 `fpi_tod_shared_driver_get_type` |

---

## 2. 指纹硬件与 USB 描述符

### 2.1 `lsusb -v -d 27c6:55a2` 完整输出

> 注：非 root 且未装 udev 规则，因此输出头部提示 `Couldn't open device, some information will be missing`。

```text
Bus 003 Device 004: ID 27c6:55a2 Shenzhen Goodix Technology Co.,Ltd. Goodix FingerPrint Device
Negotiated speed: High Speed (480Mbps)
Device Descriptor:
  bLength                18
  bDescriptorType         1
  bcdUSB               2.00
  bDeviceClass          239 Miscellaneous Device
  bDeviceSubClass         2 [unknown]
  bDeviceProtocol         1 Interface Association
  bMaxPacketSize0        64
  idVendor           0x27c6 Shenzhen Goodix Technology Co.,Ltd.
  idProduct          0x55a2 Goodix FingerPrint Device
  bcdDevice            1.00
  iManufacturer           1 Generic
  iProduct                2 Goodix FingerPrint Device
  iSerial                 0 
  bNumConfigurations      1
  Configuration Descriptor:
    bLength                 9
    bDescriptorType         2
    wTotalLength       0x0020
    bNumInterfaces          1
    bConfigurationValue     1
    iConfiguration          0 
    bmAttributes         0xa0
      (Bus Powered)
      Remote Wakeup
    MaxPower              100mA
    Interface Descriptor:
      bLength                 9
      bDescriptorType         4
      bInterfaceNumber        0
      bAlternateSetting       0
      bNumEndpoints           2
      bInterfaceClass       255 Vendor Specific Class
      bInterfaceSubClass      0 [unknown]
      bInterfaceProtocol      0 
      iInterface              0 
      Endpoint Descriptor:
        bLength                 7
        bDescriptorType         5
        bEndpointAddress     0x01  EP 1 OUT
        bmAttributes            2
          Transfer Type            Bulk
          Synch Type               None
          Usage Type               Data
        wMaxPacketSize     0x0200  1x 512 bytes
        bInterval               0
      Endpoint Descriptor:
        bLength                 7
        bDescriptorType         5
        bEndpointAddress     0x82  EP 2 IN
        bmAttributes            2
          Transfer Type            Bulk
          Synch Type               None
          Usage Type               Data
        wMaxPacketSize     0x0200  1x 512 bytes
        bInterval               0
```

- 总线拓扑：`Bus 003.Port 001 -> Port 004 (Dev 004)`，`xhci_hcd`，480 Mbps，`Driver=[none]`。
- 端点汇总：`EP 0x01 OUT`（Bulk, 512B）、`EP 0x82 IN`（Bulk, 512B）。

### 2.2 内核枚举日志（`journalctl -k -b`）

```text
12月 02 10:54:47 <hostname> kernel: usb 3-4: new high-speed USB device number 3 using xhci_hcd
12月 02 10:54:47 <hostname> kernel: usb 3-4: New USB device found, idVendor=27c6, idProduct=55a2, bcdDevice= 1.00
12月 02 10:54:47 <hostname> kernel: usb 3-4: New USB device strings: Mfr=1, Product=2, SerialNumber=0
12月 02 10:54:47 <hostname> kernel: usb 3-4: Product: Goodix FingerPrint Device
12月 02 10:54:47 <hostname> kernel: usb 3-4: Manufacturer: Generic
12月 02 03:07:57 <hostname> kernel: usb 3-4: USB disconnect, device number 3
12月 02 03:07:57 <hostname> kernel: usb 3-4: new high-speed USB device number 4 using xhci_hcd
12月 02 03:07:57 <hostname> kernel: usb 3-4: New USB device found, idVendor=27c6, idProduct=55a2, bcdDevice= 1.00
12月 02 03:07:57 <hostname> kernel: usb 3-4: New USB device strings: Mfr=1, Product=2, SerialNumber=0
12月 02 03:07:57 <hostname> kernel: usb 3-4: Product: Goodix FingerPrint Device
12月 02 03:07:57 <hostname> kernel: usb 3-4: Manufacturer: Generic
```

### 2.3 USB 电源管理与系统休眠属性

| 路径 | 当前值 | 说明 |
|---|---|---|
| `/sys/bus/usb/devices/3-4/power/control` | `auto` | 默认开启 autosuspend |
| `/sys/bus/usb/devices/3-4/power/autosuspend_delay_ms` | `2000` | 2 秒空闲后挂起 |
| `/sys/bus/usb/devices/3-4/power/runtime_status` | `suspended` | 当前处于运行时挂起态 |
| `/sys/power/mem_sleep` | `s2idle [deep]` | 宿主机实测默认启用 `deep`（S3 挂起），休眠后设备可能掉电重置 |
| `/sys/power/state` | `freeze mem` | 宿主机实测支持 `freeze` / `mem` |

---

## 3. 系统 `libfprint` 冲突排查

- 检查 `/usr/lib/x86_64-linux-gnu/libfprint-2.so.2.0.0`：
  - `strings` 中无 `55a2`。
  - 按 `FpIdEntry`（`{ guint pid; guint vid; }` 小端布局）扫描 `vid = 0x27c6`，共找到 33 个 Goodix MOC PID（`0x5840`, `0x6014`, `0x6092`, `0x6094`, `0x609a`, `0x609c`, `0x60a2`, `0x60a4`, `0x60bc`, `0x60c2`, `0x6304`, `0x631c`, `0x633c`, `0x634c`, `0x6384`, `0x639c`, `0x63ac`, `0x63bc`, `0x63cc`, `0x6496`, `0x650a`, `0x650c`, `0x6512`, `0x6582`, `0x6584`, `0x658c`, `0x6592`, `0x6594`, `0x659a`, `0x659c`, `0x66a9`, `0x689a`, `0x6a94`），**不含 `0x55a2`**。
  - `/usr/lib/udev/rules.d/` 与 `/etc/udev/rules.d/` 中均无 `55a2` 规则。
- 宿主机实测结果：
  - `fprintd-list "$USER"` → `No devices available`
  - `systemctl is-active fprintd` → `active`（注意：进入 M3 真机原型测试前如不需要 fprintd 占用或干扰，需留意其状态；目前它未认领 `27c6:55a2`）。
- 结论：系统自带 `libfprint-2` 的 `goodixmoc` 等驱动不会认领 `27c6:55a2`，不会与即将编写的 TOD 驱动产生冲突。

---

## 4. Windows 驱动原件与解包盘点（只读）

| 属性 | 值 |
|---|---|
| 文件路径 | `Fingerprint-WPSF020F4096B0.exe`（位于工作目录根，原件不移动不修改） |
| 大小 | `5,811,456` 字节（约 5.54 MiB） |
| SHA-256 | `42e3181f135c80c7590242f99440ba075e73996bac73fbf1d103526f1421f3cd` |
| 类型 | PE32 executable for MS Windows 5.00 (GUI), Intel i386；Inno Setup 5.5.7 (u) Modified by Lenovo (2019/09/26) |
| 解包目录 | `re/extracted/code$GetExtractPath$/`（全部为编译后二进制，无源码） |

解包内包含联想同机型双供应商驱动包：
- `Source/3.4.12210.12502/`：ELAN 驱动（不适用于本机 Goodix 硬件，忽略）。
- `Source/3.1.57.310/`：**Goodix 驱动（适用于本机）**，`WbdiUsb.inf` 声明 `DriverVer = 06/23/2020,3.1.57.310`，覆盖 `USB\Vid_27C6&Pid_55A2`、`USB\Vid_27C6&Pid_55A4`、`USB\Vid_0BDA&Pid_5811`。

### 4.1 Goodix `3.1.57.310` 组件清单

| 文件 | 大小 | 架构 | 角色与备注 |
|---|---|---|---|
| `WbdiUsb.inf` | 12,412 B | INF | UMDF 2.15 + `WinUsb` LowerFilter；声明 `SensorAdapter=WinBioSensorAdapter.DLL`、`EngineAdapter=GoodixEngineAdapter.DLL`、`StorageAdapter=WinBioStorageAdapter.DLL` |
| `Wbdi.dll` | 2,582,224 B | PE32+ x86-64 | **核心 UMDF 传感器驱动**（含 USB 通信、mbedTLS TLS-PSK、PSK 读写/校验、`CryptProtectData`/`CryptUnprotectData`、非 SGX 回退路径与多份内嵌固件镜像字符串，如 `GF5288_GM168SEC_APP_*` / `GF5298_GM168SEC_APP_*` / `GF5288_HT_APP_10035`，**只分析、不刷写**） |
| `GoodixEngineAdapter.dll` | 1,742,032 B | PE32+ x86-64 | 私有 WBF Engine Adapter（私有指纹匹配算法库，**只作分析、不移植、不分发**） |
| `WbdiEnclave.signed.dll` | 935,880 B | PE32+ x86-64 | Intel SGX Enclave（本机为 AMD Ryzen 平台无 SGX，仅作参考对照） |
| `AdapterEnclave.signed.dll` | 718,280 B | PE32+ x86-64 | Engine Adapter 侧 Intel SGX Enclave |
| `SessionService.exe` | 44,152 B | PE32+ x86-64 | Windows 会话/解锁通知服务 |
| `sgx_white_list_cert.bin` / `wbdiusb.cat` | 632 B / 66,201 B | 数据 / PKCS#7 | SGX 白名单证书 / WHQL 签名目录 |

---

## 5. 工具链与参考仓库状态

### 5.1 已就绪工具链（G1 完成后验证）

| 工具 / 库 | 版本 | 备注 |
|---|---|---|
| `python3` | `Python 3.14.4` | 满足 ≥ 3.13；`ssl.SSLContext.set_psk_client_callback` 为 `True`；`pyusb`/`numpy`/`PIL` 导入正常 |
| `openssl` | `OpenSSL 3.5.5 27 Jan 2026` | 含 `libssl-dev` |
| `gcc` | `gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0` | 已就绪 |
| `innoextract` / `radare2` | `1.9` / `6.0.7` | 已就绪 |
| `meson` / `ninja` / `pkg-config` / `tshark` | 已安装 | `pkg-config --modversion libfprint-2-tod-1` → `1.95.1+tod1+tod1` |
| 上游与参考源码 (`re/upstream/`) | `libfprint-1.95.1+tod1`、`goodix-fp-dump`、`libfprint-goodixtls` | 仅作线索参考，协议条款须以 Windows 二进制/真机印证 |

### 5.2 G2 待完成项（调试用 udev 规则）

- 当前 `/etc/udev/rules.d/70-goodix55a2.rules` 尚未创建，普通用户打开 `/dev/bus/usb/003/004` 返回 `[Errno 13] Access denied`。待完成 G2 门禁后复测 `pyusb` 免 sudo 访问。
