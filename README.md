# MCBE Tweaks Patcher（iOS 端补丁器）

这是把 PC 端 `mcbe_ios_tweaks_autopatch.py` 的检测与补丁逻辑移植成的原生 iOS App。它读取用户选择的 iOS Minecraft Bedrock `.ipa`，在主程序 Mach-O 中识别并应用两个补丁：

- **No Cam Reset**：相机函数内一组 NOP 槽位。
- **Item Use Delay Fix**：`now + 200ms` 传给冷却 setter 的三处站点改成 `mov x1, xzr`。另有 `all` 策略会处理同函数全部 200ms 候选。

## 运行方式

1. 把 `MCBETweaksPatcher_unsigned.ipa` 重签并安装到 iPhone/iPad。
2. 打开 App，点“选择 IPA”，选择游戏 IPA（应用选择后会自动检测）。
3. 查看版本、Profile、候选函数与站点。确认状态为“可打补丁”。
4. 选择补丁项和 ItemDelay 策略，点“打补丁并导出未签名 IPA”。
5. 点“分享/保存输出 IPA”，保存到 Files 或分享给重签工具。
6. 输出 IPA 是未签名的，需要自行重签后再安装。原始 IPA 不会被修改。

## 自动识别

- 有精确 Profile 时（当前内置 1.21.80），用 SHA-256 / Mach-O UUID / 关键页哈希确认身份，再走精确偏移。
- 没有 Profile 时，走 ARM64 语义扫描：
  - ItemDelay：扫描 `steady_clock::now()` 返回值 + `0x0BEBC200`，并传给 vtable setter 的候选；
  - NoCamReset：扫描同时含 `CameraOrbitComponent`、`SeatThirdPersonCameraRadiusOverrideComponent`、`CameraDirectLookComponent` 三个 FNV-1a 哈希的函数，识别两组写回槽位。
- 候选不唯一、结构冲突、可疑或加密主程序时不会写输出，错误会显示在报告里。
- 支持 64 位 thin/fat Mach-O 中的 arm64/arm64e 切片；ZIP 支持标准 ZIP，不支持 ZIP64 和多分卷。

## 构建

GitHub Actions 的 `Build MCBE Tweaks Patcher IPA` 工作流在 macOS runner 上直接用 iOS SDK 编译 Objective-C++ 工程，然后打包为 unsigned IPA 并上传 artifact。

本地产物路径：

```text
build/MCBETweaksPatcher.app/
dist/MCBETweaksPatcher_unsigned.ipa
```

核心代码在 `core/MCBEPatcher.mm`，界面在 `app/main.mm`，iOS 元数据在 `app/Info.plist`。

## 说明

- App 本身不联网、不依赖越狱、不注入运行时、不改原文件，只处理用户选中的 IPA。
- 当前真实样本只有 1.21.80 改版二进制；跨版本分支仍需要通过更多真实版本 IPA 做 `detect` 验证后再写入。
- 输出 IPA 的最终安装需要重签；这一步是 iOS 外部安装流程，不属于 App 内部操作。
