# Canghelm · 舱舵

**以结构隔离控制风险，以统一收束降低管理成本，以有限授权约束机器行为，以管理员主权确保最终控制。**

> 版本：**v0.5.0 方法论提案**（仅供安全设计参考，不构成生产安全保证）。
> 完整 16 章正文已迁入 [**完整中文方法论 (`docs/methodology-zh.md`)**](docs/methodology-zh.md)。

[English Introduction](README.en.md) · [完整方法论](docs/methodology-zh.md) · [可运行示例](examples/minimal/README.md) · [验证记录](docs/validation.md)

---

## 一、定位与当前状态

Canghelm（舱壁式安全治理方法，Bulkhead Security Governance）面向预算与安全人力有限的小微团队和个人开发者：假设局部模块随时可能失陷，通过真实权限边界、无 AI 基础防御与人工双端授权限制影响面。

| 状态 | 含义 | 当前交付范围 |
| :--- | :--- | :--- |
| **已确定** | 权限边界与治理原则 | 四项治理原则、七项工程原则、双箱信息边界 |
| **建议实现** | 最小工程实现参考 | Python 标准库内存态教学模型（[examples/minimal](examples/minimal/README.md)） |
| **待定** | 生产协议与部署细节 | 真实认证、密码桶密钥运维、网络隔离与独立执行器 |

---

## 二、核心结构（三条受限路径）

```mermaid
flowchart LR
    U[外部请求] --> E[入口基础防御与隔离沙箱]
    E --> B[业务接口与核心数据]
    E & B -->|固定加密错误| K[密码桶: 无智能转译]
    V[外部循环校验] -->|失败即隔离| X[执行层逐次鉴权]
    K -->|最小结构事件| S[状态与调度]
    S --> A[受限安全 Agent]
    A -->|有限动作请求| X
    H[人类管理员] -->|认证+双端临时授权| X
```

1. **模块隔离**：业务、防御、转译、证据与管理拥有独立身份与权限，不继承上级凭据。
2. **双箱信息隔离**：自动化路径只看脱敏最小事件（密码桶），完整日志入受限证据箱（仅管理员可读）。
3. **Agent 有限授权**：AI 仅做状态分析与预授权动作请求，禁止越权改业务代码、读证据库或自行扩权。
4. **管理员最终控制**：超常态动作需经独立双端批准；循环校验连续异常直接转人工锁定。

---

## 三、快速运行内存教学模型

模型仅使用 Python 3.11+ 标准库（不含真实网络拦截、认证或加密）：

```bash
python examples/minimal/demo.py
python examples/minimal/heartbeat.py
python examples/minimal/sessions.py
python -m unittest discover -s examples/minimal -p "test_*.py" -v
```

---

## 四、文档导航（`docs/`）

| 专题 | 文档 |
| :--- | :--- |
| **完整方法论（16 章全文）** | [docs/methodology-zh.md](docs/methodology-zh.md) |
| **设计状态与工程原则** | [正式设计状态](docs/design-status.md) · [原则](docs/principles.md) · [威胁模型](docs/threat-model.md) |
| **架构与隔离机制** | [参考架构](docs/architecture.md) · [双箱机制](docs/dual-box.md) · [密码桶契约](docs/cryptographic-bucket.md) |
| **授权、认证与防御循环** | [管理员认证](docs/admin-auth.md) · [独立行动授权](docs/action-authorization.md) · [权限矩阵](docs/permissions.md) · [循环校验](docs/heartbeat-defense.md) |
| **落地与验收** | [实施指南](docs/adoption.md) · [事件与动作契约](docs/events-and-actions.md) · [验收与历史验证](docs/validation.md) · [相关工作](docs/related-work.md) |

---

## 许可与贡献

拟采用 [MIT](LICENSE) 协议（[许可说明](docs/licensing.md)）；贡献与安全披露见 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [SECURITY.md](SECURITY.md)。
