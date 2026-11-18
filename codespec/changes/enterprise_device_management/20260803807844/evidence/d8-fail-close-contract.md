# D-8 fail-close 跨仓契约与联调跟踪清单

> **契约编号：** D-8（design.md:48 设计约束第 8 条；AD-03 处置证据，design.md:234/267）
> **交付对象：** 卓易通（anco）仓对接方（执行侧）；EDM 需求方（评审确认）
> **产出任务：** TASK-9（execution-plan.md:835-905）；Gate-Final 检查本文件存在性（execution-plan.md:913）
> **规范化用语：** 本文档中「必须」（MUST）/「不得」（MUST NOT）为强制条款；「建议」（SHOULD）为非强制指引；「由卓易通侧定义」表示语义所有权归执行侧。
> **术语：** 卸载黑名单=`disallowed_uninstall_apps`（FuncCode 1215）；安装白名单=`allowed_install_apps`（FuncCode 1216）；ALL 合并名单=`queryPolicy=QueryPolicy.ALL` 时全部 admin 名单的合并去重结果（spec.md:63 AC-3.2）；fail-close=查询失败时拒绝操作；fail-open=查询失败时放行操作。

---

## 1. 拉取通道（Pull Channel）

| # | 条款 | 依据 |
|---|------|------|
| 1.1 | 卓易通在每次安装/卸载拦截判定前，**必须**经 EDM 查询通道拉取 ALL 合并名单：卸载判定查 `getDisallowedUninstallApps`（策略码 1215），安装判定查 `getAllowedInstallApps`（策略码 1216），`queryPolicy=QueryPolicy.ALL`。 | design.md 时序设计 GET 路径（design.md:337-349）；spec.md:63（AC-3.2 ALL=合并去重） |
| 1.2 | 拉取通道为 EDM 内部查询通道（innerkits GetPolicy 链路，NEW 代 GET 走 `GetPolicyNew`），**不得**依赖 public API（public API 需 admin 身份，卓易通不具备）——通道选型归卓易通仓设计（proposal.md:145 Q-3），本仓保证标准查询链路可用：queryPolicy 由 Ability 读取（enterprise_device_mgr_ability.cpp:1913-1924），SELF 按 UID 解析 admin / ALL 合并（ipolicy_query.cpp:128-171）。 | proposal.md:145（Q-3）；design.md:29 |
| 1.3 | EDM **不推送**名单变更事件（拉模式；本变更无事件订阅接入，EDM 侧无推送代码，推送/系统参数模式已在 DEC-01 否决）。名单变更后的缓存失效时机由卓易通自行判定。 | proposal.md:131（外部依赖表：拉模式）；design.md:58（非目标：EDM 向卓易通主动推送） |
| 1.4 | 缓存策略（**建议**）：判定前实时拉取，或短 TTL 缓存 + 判定前刷新；若采用缓存，**建议**在拦截判定的关键路径上重新拉取一次以收敛变更窗口。缓存策略与失效时机的最终定义权在卓易通侧，EDM 不作约束。 | design.md:234（AD-03：拉模式，EDM 无主动推送与可用性保证）；proposal.md:145（假设与开放问题 Q-3：通道与缓存策略选型归卓易通侧） |

## 2. fail-close 条款（核心，强制）

| # | 条款 | 依据 |
|---|------|------|
| 2.1 | 查询失败时卓易通**必须**拒绝本次安装/卸载操作（fail-close），并**必须**记录日志/打点（建议 HiSysEvent，TAG 含名单不可用语义，便于故障归因）；**不得**将任何查询失败等同于空名单放行（fail-open）。 | design.md:48（D-8）；design.md:234（AD-03 缓解）；design.md:307 |
| 2.2 | 「查询失败」指返回码为**任何非 ERR_OK** 值，包括但不限于：`9200016`（EXECUTE_TIME_OUT，服务超时/不可用）、`9200006`（UID_INVALID，服务端账号校验失败，F-4 修订）、`9200001`（ADMIN_INACTIVE）、`9200002`（ADMIN_EDM_PERMISSION_DENIED）、`201`（PERMISSION_DENIED）、`401`（PARAM_ERROR）。卓易通**不得**以白名单式枚举「已知失败码」收窄本条款——未列出的非 ERR_OK 码同样**必须** fail-close。 | spec.md:126-133（错误码定义表）；spec.md:70（AC-3.9）；spec.md:115（E-5）；spec.md:69（AC-3.8/F-4） |
| 2.3 | EDM 侧保证 `9200016` 与「空数组」语义可区分（D-8 前提）：`GetPolicyNew` 在 SA 不可得（enterprise_device_mgr_proxy.cpp:707-708）、SendRequest 失败（:712-714）时返回 `EXECUTE_TIME_OUT(9200016)`，并将 reply 中的 `SYSTEM_ABNORMALLY(9200007)` 归一为 `9200016`（:717-720）；正常路径空名单经 reply StringVector 返回空数组且 ret=ERR_OK。卓易通**必须**以「返回码 == ERR_OK」为名单可信（含空名单）的唯一判据，**不得**以「数组为空」推断服务正常。 | design.md:29（9200016 与空名单可区分，D-8 前提）；design.md:267（AD-03 处置）；enterprise_device_mgr_proxy.cpp:691-720 |
| 2.4 | EDM 侧无独立业务超时定时器；同步 IPC 阻塞上限即 IPC 框架默认超时，超时表现为 `9200016`，按 2.1 处置。 | spec.md:115（E-5） |

## 3. 空名单语义（查询成功且返回空数组时）

| # | 条款 | 依据 |
|---|------|------|
| 3.1 | 空数组是 EDM 侧**合法存储态**（未设置/已全部移除；空数组 add/remove 为 no-op；GET 空名单返回 `[]`）。空数组**不是**错误，不触发第 2 节 fail-close。 | spec.md:37（AC-1.5 空数组 no-op）；design.md:348（GET 空名单→[]）；design.md:299（配置安全：名单默认空） |
| 3.2 | 黑名单（1215）为空 = 不拦截任何卸载。该语义由卓易通侧执行并在其文档声明。 | design.md:299；execution-plan.md:860（Files 条款 3） |
| 3.3 | 白名单（1216）为空时「放行全部」还是「拒绝全部」**由卓易通侧定义**，并**必须**在卓易通侧对接文档中显式声明；EDM 侧不裁决（fail-close 仅针对查询失败，空名单语义归执行侧）。EDM 提示：白名单空=拒绝全部为更保守取向，与 D-8 的安全意图一致。 | design.md:299（配置安全行）；execution-plan.md:860（Files 条款 3） |

## 4. 已知限制（如实披露）

| # | 限制 | 状态与依据 |
|---|------|-----------|
| 4.1 | **既存缺陷 F-5/R-7：** `GetArrayStringPolicy` 未校验 `Deserialize` 返回值（ipolicy_query.cpp:65-72），存储数据损坏时查询路径当前返回 `ERR_OK` + 空名单。该场景下卓易通**暂无法**与合法空名单（3.1）区分，构成与 AD-03 同源的 fail-open 面。 | design.md:362（R-7）；execution-plan.md:963（F-5 Accepted：用户裁决另立缺陷单跟踪，本变更不修——共享代码+兼容性评审超范围） |
| 4.2 | 该缺陷影响所有 ARRAY_STRING 策略（非本变更引入）；缺陷单修复后本特性经共享查询路径自动受益，届时**必须**同步更新本契约（收紧 4.1 为「损坏数据返回错误码，按第 2 节 fail-close」）。`CorruptedStoredPolicyNoCrashTest` 已锁定现网行为，缺陷单修复后须同步更新断言。 | design.md:362（R-7 缓解列）；execution-plan.md:963 |

## 5. 联调验收清单（SC-6 跟踪）

> 通过标准来源：proposal.md:108（SC-6：卓易通经 EDM 查询通道获得与设置一致的名单）。执行前提：外部依赖三项就绪（第 7 节）；EDM 侧设备补验（第 6 节）已完成。联调执行在卓易通侧环境，本清单为双方共同验收基线，结果回填本文件。

| # | 验收项 | 步骤 | 通过标准（断言） | 状态 |
|---|--------|------|------------------|------|
| a | 正常路径 | 双 admin（A、B）分别经 MDM API 设置 1215/1216 名单 → 卓易通以 ALL 拉取 → 执行安装/卸载拦截判定 | 卓易通拉取结果 = A∪B 合并去重，与设置一致（spec.md:63 AC-3.2 联动）；黑名单内应用卸载被拒、白名单外应用安装被拒 | ☐ 待联调 |
| b | **故障注入（fail-close 核心断言）** | mock EDM SA 不可用（停止 EDM SA / `hdc shell stop` 对应服务，或联调桩令 `LoadAndGetEdmService` 不可得）→ 卓易通触发安装/卸载判定 | 卓易通收到 `9200016`（design.md:234 注入方法）且**拒绝操作**、有日志/打点；**不得**观测到放行（AD-03 处置验证项，design.md:234 缓解列） | ☐ 待联调 |
| c | 空名单边界 | 名单未设置或已全部移除（get 返回 `[]` 且 ret=ERR_OK）→ 卓易通执行判定 | 行为与卓易通侧文档声明的 3.2/3.3 语义一致；不触发 fail-close 拒绝路径误报 | ☐ 待联调 |
| d | admin 移除后 ALL 收敛 | admin A `removeAdmin` 后卓易通以 ALL 拉取 | 结果仅含存活 admin（B）名单，A 条目不再出现（spec.md:80 AC-4.1 联动；design.md:237 AD-06） | ☐ 待联调 |
| e | 重启持久化 | EDM 服务进程重启或设备重启后卓易通拉取 | 名单与重启前一致（spec.md:36/51 AC-1.4/AC-2.4 联动） | ☐ 待联调 |

## 6. EDM 侧设备补验清单（F-1 关联，Gate-Final 输入）

> 背景：问题闭环 F-1（execution-plan.md:965，Open）——执行环境无 hdc/设备，TASK-3~8 全部 UT 以「编译 GREEN + 符号编入」为阶段判据，运行态验证顺延设备可用后补跑。以下清单为 Gate-Final（execution-plan.md:913）设备补验输入，命令统一引用 execution-plan「构建与验证环境」表（execution-plan.md:53-66）：编译 `./build.sh --product-name rk3568 --ccache --build-target enterprise_device_management`；测试编译 `--build-target enterprise_device_management_test`；UT `bash test/testfwk/developer_test/start.sh run -t UT -tp enterprise_device_management`（前置 `fix_test_config.py` 绝对路径检查）；设备前置 `hdc list targets` 确认 rk3568 在线且 SN 匹配。

| # | 补验项 | 依据/来源 | 通过标准 | 状态 |
|---|--------|-----------|----------|------|
| 6.1 | 17 条 e2e 用例运行（`VirtualAppsPolicyE2ETest` 全套），含 GTEST_SKIP×3 自动升级确认（`PluginPermissionConsistencyTest`/`SetGetRoundTripViaServiceChainTest`/`ConcurrentSetViaServiceChainTest` 在设备插件 SO 可用时不得再 SKIP） | task-7-report.md §1（17 用例、3 用例含 GTEST_SKIP 自适应降级）；execution-plan.md:96 | Test Summary failed=0；3 条 SKIP 用例在设备上实际执行并通过 | ☐ 待设备 |
| 6.2 | `TestExactSuperAdminPermissions` 回归确认（白名单式遍历声明未经运行核实） | policy_query_config_table_test.cpp:317；progress.md:47；task-6-report.md:65 | 用例通过，新码不引发既有条目回归失败 | ☐ 待设备 |
| 6.3 | SA-null 真机停服负例：真机停止 EDM SA 后调用 GET → `9200016`（补齐 TASK-3 UT 以 SendRequest-fail 等价覆盖的字面 SA-null 路径） | task-3-report.md:69（D-1 机制偏差）；execution-plan.md:93（AC-3.9 真机停服端到端为设备补验项） | 实测抛出 9200016；与 2.3 可区分性条款一致（非空数组+ERR_OK） | ☐ 待设备 |
| 6.4 | JS 层 401 抽验（AC-3.7）：`addDisallowedUninstallApps(["x"], -1)` 或含非字符串元素 → BusinessError 401 | spec.md:68（AC-3.7）；execution-plan.md:91；progress.md:53 | 实测 401，不发起 IPC | ☐ 待设备 |
| 6.5 | fuzz 短跑（AC-DFX.1）：testfwk FUZZ 或直推二进制 `-max_total_time=300`（补跑指引 task-8-report.md §5） | spec.md:89（AC-DFX.1）；execution-plan.md:96；task-8-report.md:79-92 | 无 CppCrash / `SUMMARY: libFuzzer: deadly signal`；记录时长与迭代数 | ☐ 待设备 |
| 6.6 | `import enterprise.virtualManager` 成功 + add/get/remove 往返一致抽验（含重启持久化、非法参数 401/9200012 实测） | execution-plan.md:913（Gate-Final 设备抽验记录）；design.md:360（R-5） | import 成功；JS 层往返与 spec AC-1.x/2.x/3.x 一致 | ☐ 待设备 |

## 7. 外部依赖状态表

> 来源：proposal.md:125-131（外部依赖表）、proposal.md:121-123（影响范围）；R-2 缓解：EDM 侧以 UT 全链路自证，联调项独立跟踪（design.md:357）。

| 依赖仓 | 交付物 | 当前状态 | 对本契约的影响 |
|--------|--------|----------|----------------|
| interface_sdk-js | `@ohos.enterprise.virtualManager.d.ts`（中英） | TASK-1 证据已备：evidence/task1-api-declaration-en.diff / -zh.diff、evidence/api-declaration/（execution-plan.md:138 Done）；实际 PR 提交待需求方发起（execution-plan.md:102）。**待办：** d.ts 基线未声明 `401` 与 `9200006`（@throws 仅 201/9200001/9200002/9200012/9200016），是否补声明由需求方在 SDK PR 时决策（spec.md:135 F-4 注；progress.md TASK-7 ruling「9200006/401 列 SDK PR 待办」） | 不阻塞本契约；卓易通侧实现**必须**按第 2 节处理全部非 ERR_OK 码，不受 d.ts 声明范围限制 |
| access_token | `ohos.permission.ENTERPRISE_MANAGE_VIRTUAL` 权限定义与 APL 定级（proposal.md:143 Q-1） | 未就绪；本仓已按 D-3 单一来源常量先行落库，权限未定义仅影响真机授权验证，不阻塞本仓编码与 UT（design.md:357 R-2） | 第 6 节设备补验中权限相关用例（6.1/6.4/6.6）需权限定义就绪后方可全量执行 |
| 卓易通（anco）仓 | 名单拉取与安装/卸载拦截执行（proposal.md:131） | 未开始对接；**本契约（第 1~5 节）为交付物**，卓易通侧实现与文档声明（3.3）完成后启动第 5 节联调 | SC-6 闭环依赖此项；联调结果回填第 5 节状态列 |

---

## 引用索引

| 引用 | 位置 |
|------|------|
| D-8 设计约束 | design.md:48 |
| AD-03 分析与处置 | design.md:234（DFX 表）、design.md:267（处置表：纳入设计约束） |
| 时序设计（GET 路径/queryPolicy） | design.md:309-350 |
| R-4（卓易通 fail-open 风险）/ R-7（既存缺陷） | design.md:359 / design.md:362 |
| GetPolicyNew 归一语义（9200016 可区分性） | interfaces/inner_api/common/src/enterprise_device_mgr_proxy.cpp:691-720 |
| SELF/ALL 解析、queryPolicy 读取 | services/edm/src/query_policy/ipolicy_query.cpp:128-171；services/edm/src/enterprise_device_mgr_ability.cpp:1913-1924 |
| GetArrayStringPolicy 未校验 Deserialize（F-5） | services/edm/src/query_policy/ipolicy_query.cpp:65-72 |
| AC-3.9 / E-5 / 错误码表 / F-4 注 | spec.md:70 / spec.md:115 / spec.md:126-133 / spec.md:135 |
| SC-6 / Q-3 / 外部依赖表 | proposal.md:108 / proposal.md:145 / proposal.md:125-131 |
| Gate-Final / 构建与验证环境 / 问题闭环 F-1/F-4/F-5 | execution-plan.md:913 / execution-plan.md:53-66 / execution-plan.md:965/962/963 |

## 评审与修订记录

| 日期 | 事件 | 结果 |
|------|------|------|
| 2026-11-18 | TASK-9 初版产出（GREEN 自查：本文档 §1~§7 覆盖任务要求 7 项条款，见 task-9-report.md） | 待评审 |
| — | 需求方/卓易通对接方评审确认 | Pending（契约评审随 Gate-Final/需求方确认；意见回填本表并修订正文） |
| — | F-5 缺陷单修复后收紧 §4.1 | 未触发（依赖外部缺陷单） |
