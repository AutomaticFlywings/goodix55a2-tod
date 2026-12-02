# goodix55a2 — Goodix 27c6:55a2 的 libfprint-2-tod1 驱动

Goodix `27c6:55a2` 指纹模块（GF3206 图像传感器 + Realtek RTSEC MCU，TLS 1.2 PSK 加密通道）
的 TOD 可加载驱动，主机侧用 SIGFM（OpenCV SIFT）匹配。在 Lenovo XiaoXin-15ARE 2020 +
Ubuntu 26.04 上开发验证：fprintd 录入/验证、GNOME 锁屏、sudo（pam_fprintd）、deep 休眠
（含锁屏等待指纹时合盖）均可用。其他同 VID:PID 的机器未测试，风险自负。

协议细节与证据见 [PROTOCOL.md](PROTOCOL.md)，硬件信息见 [HARDWARE.md](HARDWARE.md)。

## 安全保证

- **不写 MCU Flash**：`src/gx_proto.c` 的命令白名单只允许 12 条已验证命令；
  `0xA4/0xE0/0xF0/0xF4/0xF8/0xAE` 与带 bit1 的 `0xA2` 在编码层直接拒绝（单元测试覆盖），
  双系统 Windows Hello 配对不受影响。
- **PSK 不外泄**：只从 root 可读文件读取，不写日志，用完清零。
- **不替换系统库**；每次录入/验证都**现场采集背景**，驱动不往磁盘写任何生物特征数据。

## 获取你自己的 PSK

仓库里**没有**任何 PSK。每台机器的 PSK 是 Windows 配对时生成的，各不相同。获取步骤
（对传感器只读，不写入任何内容）：

1. Linux：`python3 proto/gx_probe.py`（需要 `pyusb` 和设备访问权限，可临时安装
   `packaging/70-goodix55a2.rules`）。会保存 DPAPI 密封的 PSK（`proto/logs/psk_sealed.bin`）
   和 MCU 的 PMK HMAC（`proto/logs/probe-001.json`）。
2. 在完成配对的那个 Windows 上，把这两个文件放到脚本旁边，以管理员身份运行：
   `powershell -ExecutionPolicy Bypass -File windows\export-psk.ps1`。
   脚本以 `LOCAL SERVICE` 身份解封，PMK HMAC 校验通过才写出 `psk.hex`。
3. 回到 Linux，放到 `proto/logs/psk.hex`（`chmod 600`），用 `python3 proto/verify_psk.py`
   校验，然后删除 Windows 上的副本。

`proto/logs/` 与 `proto/out/` 已加入 `.gitignore`，**绝不要提交其中的文件**。

## 构建与离线测试

```bash
sudo apt install meson ninja-build g++ libfprint-2-tod-dev libgusb-dev libssl-dev \
                 libopencv-features2d-dev          # 或 libopencv-dev
meson setup build && ninja -C build
meson test -C build
```

## 安装 / 更新 / 卸载

```bash
sudo install -D -m 0644 build/libfprint-2-tod-1-goodix55a2.so \
     /usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/libfprint-2-tod-1-goodix55a2.so
sudo install -d -m 0700 -o root -g root /etc/goodix-55a2
sudo install -m 0600 -o root -g root proto/logs/psk.hex /etc/goodix-55a2/psk.hex
sudo systemctl stop fprintd

fprintd-enroll -f right-index-finger && fprintd-verify -f right-index-finger
sudo pam-auth-update --enable fprintd       # 可选；回滚: --disable fprintd

# 卸载
sudo pam-auth-update --disable fprintd; fprintd-delete "$USER"
sudo rm /usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/libfprint-2-tod-1-goodix55a2.so
sudo rm -r /etc/goodix-55a2; sudo systemctl stop fprintd
```

该 `.so` 不属于任何 apt 包；若 `libfprint-2-tod1` 升级改变了 TOD ABI，需要
`meson setup --wipe build && ninja -C build` 后重新安装。

## 工作原理

- 每次录入/验证都完整执行 10 步初始化（约 0.35 s）：传感器复位 → Chip ID `0x2208` → OTP →
  TLS 握手 → 下发 GF3206 配置 → `0xC4` → FDT 基线 → 现场背景帧。冷启动、deep 唤醒、
  USB 自动挂起、出错恢复都走同一条路径。
- 校准时若传感器被盖住（FDT `touch_flag≠0`，或与本进程上一张干净帧相比明显下降），
  等待抬起后重新采样；不存盘、不复用旧背景。
- 采图：`0x32` 等按下 → `0x20` 加密图像（TLS 解密、CRC32、12-bit 解包）→ 背景差分 →
  SIFT → `0x34` 等抬起；匹配阈值 25（达到即提前返回），模板 15 帧。
- 系统挂起时进行中的动作暂停，唤醒后重新初始化并继续。

## 已知限制

- 识别率数据来自单机小样本（离线 FRR 10%、FAR 0%；真机同指 5/5、异指 0/5）。
- 校准阈值来自单一环境测量；`touch_flag` 判据与环境无关。
- `src/gx_proto.c` / `proto/gf3206.py` 中的 256 字节 GF3206 配置表取自厂商 Windows 驱动，
  仅用于互操作；仓库不包含任何厂商二进制文件。
