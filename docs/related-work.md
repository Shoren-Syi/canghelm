# 与已有理念及开源项目的关系

本文件是[完整方法论](../README.md)的专项资料，与主文档使用同一套术语、权限和模块边界。

本项目的特色是面向小微环境的组合逻辑：**结构先行、独立防御、统一收束、机器限权、管理员主权、有效动作**。不宣称下列概念原创，也不代表相关项目或机构认可本提案。

以下资料于 2026-10-19 查阅，使用官方文档或项目仓库；仅作架构对照，不是完整安全审计、选型排名或性能比较。引入产品之前仍应验证当前版本、许可、维护状态与实际权限范围。

## 成熟理念

| 概念与一手资料 | 联系 | 本方法的范围与取舍 |
| --- | --- | --- |
| [Bulkhead Pattern](https://learn.microsoft.com/en-us/azure/architecture/patterns/bulkhead) | 隔开故障影响，避免连锁传播 | 从可用性隔离延伸到权限、数据与管理职责；不把限额池等同完整安全边界 |
| [最小权限](https://csrc.nist.gov/glossary/term/least_privilege) | 主体仅获得完成职责必要的能力 | 将 Agent 的权限落实为固定动作、目标、预设参数与预算 |
| [职责分离](https://csrc.nist.gov/glossary/term/separation_of_duty) | 分开授权、执行、审计及解密职责 | 唯一管理员并不实现多人互相制衡；不能声称满足双人控制要求 |
| [SOAR：Shuffle 官方入门](https://shuffler.io/docs/getting_started) | 编排安全动作与响应流程 | 借鉴事件到动作的组织方式，不要求部署完整 SOAR 平台 |
| [Zero Trust：NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) | 网络位置本身不足以建立信任 | 内网入口仍做身份与授权验证，不声称实现完整零信任架构 |
| [Defense in Depth：NIST 术语](https://csrc.nist.gov/glossary/term/defense_in_depth) | 多层措施限制单点失效的影响 | 保留入口与业务内部必要校验，但每层都要有明确价值，不堆无收益防御 |
| [OWASP：Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) | 过多工具、权限和自治会扩大危害 | 机器调度限权，执行端强制检查；不默认原始攻击载荷已进入本架构 Agent |

2026-10-20 核对：[NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) 说明不因网络位置建立隐式信任，本方法将其落实为模块接口逐次授权与独立身份，未宣称完整零信任产品或认证。会话要求参考 [OWASP 会话管理指南](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) 的服务端期限、注销和关窗限制；不为此增加身份平台。攻击经济学是本项目组合设计的评价目标，不声称已定量证明攻击成本或发明上述概念。

## 相关开源项目

| 项目与官方来源 | 可借鉴的部分 | 与本方法的区别 / 接入前检查 |
| --- | --- | --- |
| [CrowdSec 仓库](https://github.com/crowdsecurity/crowdsec) / [架构说明](https://docs.crowdsec.net/docs/intro/) | 日志处理、决策与 Remediation Components 分工，可单机或分布式 | 它是实际检测与控制产品；本方法规定更广的治理边界，不复制完整产品；检查数据共享配置、API 身份与执行范围 |
| [Fail2ban](https://github.com/fail2ban/fail2ban) | 根据日志匹配和既定动作进行主机控制，无需 AI | 可作为局部防御能力；检查日志来源、误封、主机权限与动作配置，不能把全部控制配置暴露给 Agent |
| [OWASP Coraza](https://github.com/corazawaf/coraza) | 可集成的 Web 应用防火墙能力 | 是入口防护组件而非管理员授权体系；规则、日志处理与 Agent 调度边界仍需部署者落实 |
| [Shuffle](https://github.com/Shuffle/Shuffle) / [官方说明](https://shuffler.io/docs/getting_started) | 安全工作流与集成编排 | 是更通用的自动化平台；不要求小微项目部署它，尤其不能直接向 Agent 开放任意连接器或凭据 |

双箱机制约束所有候选集成：日志型产品如果要求读取详细日志箱或完整证据副本，就不能按该方式直接接入。应选择符合最小信息契约的能力，不通过旁路副本重建面向 AI 的原始证据访问。

这些都是候选参照，不是仓库依赖，也不是已经实现的集成。当前示例只用 Python 标准库，不拉取或运行这些项目。尽量复用满足需求的现成能力；需要很少规则时，也可从现有入口的限流与一个小型受限适配器起步。
