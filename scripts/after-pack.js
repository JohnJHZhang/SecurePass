'use strict';

/**
 * electron-builder afterPack 钩子
 *
 * 解决的问题：mac.identity 为 null 时 electron-builder 会跳过签名，
 * 但 Electron 二进制自带 linker-signed 的 ad-hoc 签名（Identifier=Electron），
 * 打包改写资源后该签名与资源不匹配，codesign --verify 报
 * "code has no resources but signature indicates they must be present"，
 * macOS 遂判定应用签名损坏并提示「包含恶意软件」。
 *
 * 处理方式：在打包完成后，对本机架构的 .app 重新做一次完整的 ad-hoc 签名，
 * 让 Identifier 归位为真实的 bundle id 且签名覆盖全部资源。
 * 这一步只影响本机构建产物；无法替代 Apple Developer 正式签名与公证。
 */

const { execFileSync } = require('child_process');
const path = require('path');
const fs = require('fs');

exports.default = async function afterPack(context) {
  // 仅在 macOS 平台执行
  if (context.electronPlatformName !== 'darwin') return;

  const appName = context.packager.appInfo.productFilename;
  const appPath = path.join(context.appOutDir, `${appName}.app`);

  if (!fs.existsSync(appPath)) {
    console.warn(`[afterPack] 未找到应用包，跳过 ad-hoc 签名：${appPath}`);
    return;
  }

  console.log(`[afterPack] 对 ${path.basename(appPath)} 执行 ad-hoc 签名`);

  try {
    // --deep 递归签名 Frameworks 与 Helper，--force 覆盖残留的 linker 签名
    execFileSync('codesign', ['--force', '--deep', '--sign', '-', appPath], {
      stdio: 'inherit'
    });
    // 严格校验，签名不完整时直接抛出，避免产出被系统拦截的安装包
    execFileSync('codesign', ['--verify', '--deep', '--strict', appPath], {
      stdio: 'inherit'
    });
    console.log('[afterPack] ad-hoc 签名完成并通过严格校验');
  } catch (err) {
    // 签名失败不应静默通过，明确抛出以便构建失败可见
    throw new Error(`[afterPack] ad-hoc 签名失败：${err.message}`);
  }
};
