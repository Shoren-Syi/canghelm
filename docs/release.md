# 发布检查

本文件是[完整方法论](../README.md)的专项资料，与主文档使用同一套术语、权限和模块边界。

本仓库为 Canghelm（舱舵）v0.5.0 方法论提案，发布目标为 [Shoren-Syi/canghelm](https://github.com/Shoren-Syi/canghelm)。用户已明确授权本次推送。内容仅供参考，不构成生产安全保证。

## 已确定

未经用户明确授权不发布。发布方法论文档不等于认证机制已实现或产品已生产验证。

## 建议检查顺序

1. 审阅 README、设计状态、原则、架构、权限与案例，确认正式设计依据前后一致；双箱须保持最小事件与完整证据分路，密码桶不处理完整日志，业务写入权不包含历史读改删，详细证据仅经管理员专用认证通道访问。超常态行动必须独立双端授权，人类直接管理与接管不依赖 AI。
2. 确认名称、实际权利人署名与 MIT 许可；查阅外部项目的当前许可与状态。
3. 运行示例、测试与文档链接检查，阅读未验证范围。
4. 检查无真实密钥、凭证文件、业务数据、内部地址与敏感日志。
5. 若接收私密漏洞报告，先设置真实渠道再更新 SECURITY.md。
6. 明确远程所有者、仓库可见性、是否立即公开；得到用户授权后才提交与推送。

## GitHub 元数据

仓库名：`canghelm`。

英文简介：`A lightweight security design approach exploring module isolation, independent defense, limited AI agent permissions, and administrator control for small teams and individual developers. For reference only.`

候选主题：`security-architecture`、`least-privilege`、`ai-agents`、`small-business`、`governance`。

候选首个公开标签：`v0.5.0`。不需要先做站点、软件包、复杂 CI 或营销徽章。高权限认证细节在文档中仍应保持“待定”，不能为了发布好看而改写为已完成。
