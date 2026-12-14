# 安全策略 / Security Policy

## 报告漏洞 / Reporting a vulnerability

请不要在公开的议题里报告漏洞，尤其是可以绕过检测的方法。

请私下报告：在本仓库的 **Security** 标签页点 **Report a vulnerability**；如果无法使用，发邮件到 contact@matrixplus.io，标题以 `[SECURITY]` 开头。

请写明受影响的组件与版本（提交哈希即可）、复现步骤或概念验证，以及你观察到的影响。发送前请从日志里去掉主机名、地址和凭据。

Please do not report vulnerabilities in public issues, especially ways to bypass detection.

Report privately: on this repository's **Security** tab, choose **Report a vulnerability**. If that is not available, email contact@matrixplus.io with a subject starting with `[SECURITY]`.

Include the affected component and version (a commit hash is enough), steps to reproduce or a proof of concept, and the impact you observed. Remove host names, addresses and credentials from logs before sending.

## 处理流程 / What to expect

本项目由维护者尽力维护，目标是：3 个工作日内确认收到；10 个工作日内给出初步评估与严重程度（CVSS v3.1）；修复按严重程度排期，严重问题优先于其他所有工作。修复发布时附 GitHub 安全公告，除非你希望匿名，否则会在公告中致谢。请在修复发布之后再公开披露。

This project is maintained on a best-effort basis. Our targets: acknowledge within 3 business days; an initial assessment and severity rating (CVSS v3.1) within 10 business days; fixes scheduled by severity, with critical issues ahead of all other work. Fixes are published with a GitHub Security Advisory, crediting you unless you prefer to stay anonymous. Please wait for the fix before disclosing publicly.

## 支持的版本 / Supported versions

MXWAF 目前是 0.1 预览版，不建议用于生产防护。安全修复只进最新代码，不为旧提交单独出补丁。

MXWAF is a 0.1 preview and is not recommended for production protection. Security fixes go into the latest code only; older commits are not patched separately.
