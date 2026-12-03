# 07 - 错误码规范

> 来源 Bug: 错误码值冲突、STRING vs NUMBER 类型不一致、异步错误码未传递

## 规则 7.1：新接口错误码统一使用 NUMBER 类型

**错误根因**: 新接口错误码以 STRING 类型返回给 JS 侧，应使用 NUMBER 类型，导致类型不一致。

**来源**: 多个提交（`4deaa9cd`, `acd0d3e8`, `baedaae4`, `307abff5`, `085f80b7`, `e76bf125`）— `installForResult`、`deviceControl.OperateDevice` 等接口错误码为 STRING。

**正确做法**: 在 `AddonMethodSign` 中设置 `errcodeType = ErrcodeType::NUMBER`

```cpp
void XxxAddon::SetPolicyCommon(AddonMethodSign &addonMethodSign, int policyCode) {
    addonMethodSign.name = "setXxxPolicy";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::BOOLEAN};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.policyCode = policyCode;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;  // 新接口必须用 NUMBER
}
```

**检查清单**:
- [ ] 所有新接口的 `AddonMethodSign.errcodeType` 必须设为 `ErrcodeType::NUMBER`
- [ ] 旧接口（已有 STRING 错误码的）在升级时应迁移为 NUMBER
- [ ] 错误码创建使用 `CreateErrorByType(env, ret, "", addonMethodSign.errcodeType)`

---

## 规则 7.2：错误码值不能与其他错误码冲突

**错误根因**: `EDM_ERR_UKEY_TIMEOUT` 错误码值 9201052 与 `FORM_TYPE_NOT_SUPPORT`（9201050）等分配有误。

**来源**: `e6ab56e2` — UKEY_TIMEOUT 从 9201050 改为 9201052（原值与 FORM_TYPE_NOT_SUPPORT 冲突）。

**检查清单**:
- [ ] 新增错误码时，检查 `edm_errors.h` 中是否已有相同值
- [ ] 错误码值应连续分配，新增时找到当前最大值 +1
- [ ] 错误码命名应清晰表达错误语义

```cpp
// common/native/include/edm_errors.h
namespace EdmReturnErrCode {
    constexpr uint32_t FORM_TYPE_NOT_SUPPORT = 9201050;
    constexpr uint32_t ADD_FORM_FAILED = 9201051;
    constexpr uint32_t EDM_ERR_UKEY_TIMEOUT = 9201052;  // 不能与上面冲突
    constexpr uint32_t SYSTEM_TIMER_MAX_COUNT_REACHED = 9201053;
};
```

---

## 规则 7.3：异步接口错误码必须通过 errcodeType 正确传递

**错误根因**: `AddonMethodAdapter` 未将 `methodSign.errcodeType` 传递给 `adapterAddonData`，导致异步回调中错误码类型错误。

**来源**: `816bd975` — 3 个异步接口错误码返回 STRING 而非 NUMBER。

详见 [03-napi-and-js-interop.md 规则 3.2](./03-napi-and-js-interop.md#规则-32addonmethodadapter-必须传递-errcodetype)。

**核心要求**:
```cpp
// napi_edm_adapter.cpp — AddonMethodAdapter
adapterAddonData->errcodeType = methodSign.errcodeType;  // 必须传递
```

**检查清单**:
- [ ] 新增异步接口后，测试 JS 侧收到的错误码是 number 还是 string
- [ ] 确认 `AddonMethodAdapter` 中 errcodeType 已正确传递

---

## 规则 7.4：异步接口不支持时必须返回正确错误码

**错误根因**: `StartCollectLog` 异步接口在设备不支持时应返回 801 错误码，但未正确返回。

**来源**: `c6d5f11b` — StartCollectLog 未返回 801。

**检查清单**:
- [ ] 异步接口在设备不支持/功能未开启时，必须返回正确的错误码（如 801）
- [ ] 不要静默返回成功，也不要返回通用的 SYSTEM_ABNORMALLY
- [ ] 错误码信息应该对用户有指导意义（说明哪个功能不支持）

---

## 规则 7.5：子系统错误码必须做语义映射，禁止直接透传

**错误根因**: EDM 调用的子系统（USB、WiFi、Bluetooth 等）返回的错误码语义与 EDM 用户可见错误码不一致。直接透传子系统错误码会让用户困惑（如 USB 返回"接口不支持"，用户实际需要知道的是"参数校验失败"或"系统异常"）。

**来源**:
- `49811a23` — `MapUsbRet` 将 USB `INTERFACE_UNSUPPORTED` 直接透传，应映射为 `PARAMETER_VERIFICATION_FAILED`。
- `94edffa2` — Proxy 为 null 时返回 `EXECUTE_TIME_OUT`（超时），应为 `SYSTEM_ABNORMALLY`（系统异常）。
- `0ecff7a7` — `PARAM_ERROR` 应为 `PARAMETER_VERIFICATION_FAILED`；`SYSTEM_ABNORMALLY` 用于 IPC 失败场景应为 `EXECUTE_TIME_OUT`。

**错误写法**:
```cpp
ErrCode MapUsbRet(int32_t usbRet, const char *apiName)
{
    if (usbRet == static_cast<int32_t>(EdmReturnErrCode::INTERFACE_UNSUPPORTED)) {
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;  // 直接透传，用户困惑
    }
    // ...
}

// Proxy 为 null
auto proxy = UsbManagerProxy::GetUsbManagerProxy();
if (proxy == nullptr) {
    napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, ...));  // 不是超时
    return nullptr;
}
```

**正确写法**:
```cpp
ErrCode MapUsbRet(int32_t usbRet, const char *apiName)
{
    if (usbRet == static_cast<int32_t>(EdmReturnErrCode::INTERFACE_UNSUPPORTED)) {
        EDMLOGW("UsbDeviceControlUtils %{public}s: parameter verification failed", apiName);
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;  // 语义映射
    }
    // ...
}

// Proxy 为 null
if (proxy == nullptr) {
    napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, ...));  // 9200016，见规则 7.8
    return nullptr;
}
```

**错误码语义映射参考表**:
| 子系统返回 | EDM 映射 | 理由 |
|-----------|---------|------|
| `INTERFACE_UNSUPPORTED` | `PARAMETER_VERIFICATION_FAILED` | 子系统不支持该操作通常因参数不匹配 |
| Proxy/Service 为 null | `EXECUTE_TIME_OUT` (9200016) | 系统服务未就绪，应用无法处理（见规则 7.8） |
| IPC 调用失败/无响应 | `EXECUTE_TIME_OUT` | 真正的超时场景 |
| 参数格式错误 | `PARAMETER_VERIFICATION_FAILED` | 非 `PARAM_ERROR`（仅用于 NAPI 参数解析，见规则 7.7） |

**检查清单**:
- [ ] 所有 `MapXxxRet()` 函数必须将子系统错误码映射到语义正确的 EDM 错误码
- [ ] Proxy/Service 为 null 时返回 `EXECUTE_TIME_OUT` (9200016)，禁止返回 `SYSTEM_ABNORMALLY` (9200007)（见规则 7.8）
- [ ] `PARAM_ERROR` (401) 仅用于 NAPI 层参数解析失败，Service/Plugin 层用 `PARAMETER_VERIFICATION_FAILED`（见规则 7.7）
- [ ] 新增子系统对接时，为该子系统建立完整的错误码映射表

---

## 规则 7.6：userId/accountId 校验必须区分负数和零，返回不同错误码

**错误根因**: `userId <= 0` 将负数（参数错误）和零（账号无效）混为同一错误码，导致用户无法区分是参数传错还是账号不存在。

**来源**: `57b84a3e` — `EnabledNotificationBundlesPlugin` 和 `EnabledNotificationBundlesQuery` 中 `userId <= 0` 统一返回 `UID_INVALID`。`21949d95` — `RemoveAllNotificationsPlugin` 未校验 accountId 是否存在。

**错误写法**:
```cpp
if (userId <= 0) {
    return EdmReturnErrCode::UID_INVALID;  // 负数和零混为一谈
}
```

**正确写法**:
```cpp
if (userId < 0) {
    EDMLOGE("negative userId=%{public}d", userId);
    return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;  // 参数错误
}
if (userId == 0) {
    EDMLOGE("userId is zero");
    return EdmReturnErrCode::UID_INVALID;  // 账号无效
}
// 进一步校验账号是否存在
bool isExist = false;
std::make_shared<EdmOsAccountManagerImpl>()->IsOsAccountExists(userId, isExist);
if (!isExist) {
    return EdmReturnErrCode::UID_INVALID;  // 账号不存在
}
```

**userId 校验决策表**:
| userId 值 | 错误码 | 语义 |
|-----------|--------|------|
| `< 0` | `PARAMETER_VERIFICATION_FAILED` | 参数非法（传入了负数） |
| `== 0` | `UID_INVALID` (9200006) | 账号 ID 无效（零不是合法账号） |
| `> 0` 但不存在 | `UID_INVALID` (9200006) | 账号不存在 |
| `> 0` 且存在 | 继续执行 | 正常 |

**检查清单**:
- [ ] 搜索所有 `userId <= 0`、`accountId <= 0`、`userId < 0` 的校验，拆分为 `< 0` 和 `== 0` 两个分支
- [ ] 负数 → `PARAMETER_VERIFICATION_FAILED`；零 → `UID_INVALID`
- [ ] 接收 accountId 参数的接口，必须额外调用 `IsOsAccountExists` 校验账号存在性
- [ ] Addon 层 `convertXxx` lambda 中也需对 userId 做上述校验

---

## 规则 7.7：401 错误码仅限 NAPI 层参数校验使用，且必须同步返回

**错误根因**: `PARAM_ERROR` (401) 是 OpenHarmony 通用参数错误码，仅在 NAPI/Addon 层用于参数类型不匹配或参数个数不足时返回。Service/Plugin 层返回 401 会导致：
1. 应用侧无法区分是 NAPI 参数错误还是 Service 层业务错误
2. 401 在异步接口中被错误地通过异步回调返回，导致应用侧 Promise `.catch()` 无法及时捕获

**来源**:
- `0ecff7a7` — Service 层 `PARAM_ERROR` (401) 替换为 `PARAMETER_VERIFICATION_FAILED` (9200012) 和 `EXECUTE_TIME_OUT` (9200016)。
- `bd67b30b` — NAPI 层 `telephony_manager` 参数个数/类型错误返回 401。
- `665d9167` — `DeviceSettingsAddon` 通过 `ASSERT_AND_THROW_PARAM_ERROR` 同步抛出 401。

**错误写法**:
```cpp
// Service/Plugin 层返回 401
ErrCode XxxPlugin::OnHandlePolicy(...) {
    if (netId < 0) {
        return EdmReturnErrCode::PARAM_ERROR;  // 401，不应在 Service 层使用
    }
    int32_t ret = NetsysController::GetInstance().FlushDnsCache(netId);
    if (ret != ERR_OK) {
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;  // 9200007，见规则 7.8
    }
}
```

**正确写法**:
```cpp
// NAPI 层：参数类型/个数校验失败，通过 napi_throw 同步返回 401
napi_value XxxAddon::Method(napi_env env, napi_callback_info info) {
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr));
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_TWO, "parameter count error");
    // 401 通过 napi_throw 同步返回给应用
}

// Service/Plugin 层：返回 PARAMETER_VERIFICATION_FAILED (9200012) 或更详细错误码
ErrCode XxxPlugin::OnHandlePolicy(...) {
    if (netId < 0) {
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;  // 9200012
    }
    int32_t ret = NetsysController::GetInstance().FlushDnsCache(netId);
    if (ret != ERR_OK) {
        return EdmReturnErrCode::EXECUTE_TIME_OUT;  // 9200016，见规则 7.8
    }
}
```

**错误码分层使用规则**:
| 错误码 | 值 | 允许使用的层 | 场景 | 返回方式 |
|--------|-----|------------|------|---------|
| `PARAM_ERROR` | 401 | **仅 NAPI/Addon 层** | 参数类型不匹配、参数个数不足 | **同步** `napi_throw` |
| `PARAMETER_VERIFICATION_FAILED` | 9200012 | Service/Plugin 层 | 参数业务校验失败（值非法、格式错误） | 异步（见规则 7.9） |
| `EXECUTE_TIME_OUT` | 9200016 | Service/Plugin 层 | 系统服务异常，应用无法处理 | 异步（见规则 7.9） |

**禁止滥用 `PARAMETER_VERIFICATION_FAILED` (9200012)**:

9200012 仅用于**通用的**参数业务校验失败（值非法、格式错误），当 `edm_errors.h` 中存在更贴切的错误码时，必须使用更具体的错误码，禁止把 9200012 当万能码。

| 场景 | 禁止 | 应使用 | 理由 |
|------|------|--------|------|
| userId < 0 | — | `PARAMETER_VERIFICATION_FAILED` (9200012) | ✅ 通用参数错误，无更具体码 |
| userId == 0 或账号不存在 | ~~9200012~~ | `UID_INVALID` (9200006) | 有专门的账号错误码 |
| 策略列表超限 | ~~9200012~~ | `POLICY_LIST_OVER_SIZE` (9200019) | 有专门的超限码 |
| 配置冲突 | ~~9200012~~ | `CONFIGURATION_CONFLICT_FAILED` (9200010) | 有专门的冲突码 |
| Admin 未激活 | ~~9200012~~ | `ADMIN_INACTIVE` (9200001) | 有专门的状态码 |
| Admin 权限不足 | ~~9200012~~ | `ADMIN_EDM_PERMISSION_DENIED` (9200002) | 有专门的权限码 |
| 跨用户操作不允许 | ~~9200012~~ | `CROSS_USER_NOT_ALLOWED` (9200020) | 有专门的跨用户码 |
| 组件无效 | ~~9200012~~ | `COMPONENT_INVALID` (9200003) | 有专门的组件码 |

**检查清单**:
- [ ] 搜索 Service/Plugin 层代码中的 `PARAM_ERROR` 和 `401`，全部替换为 `PARAMETER_VERIFICATION_FAILED` 或更详细错误码
- [ ] 401 仅在 NAPI/Addon 层通过 `ASSERT_AND_THROW_PARAM_ERROR` 或 `napi_throw` 同步返回
- [ ] 401 禁止通过异步回调（Promise reject / callback error）返回
- [ ] Addon 层 `convertXxx` lambda 返回 `PARAM_ERROR` 是允许的（在 NAPI 层内）
- [ ] 使用 9200012 前，先查 `edm_errors.h` 是否有更贴切的错误码（如 `UID_INVALID`、`ADMIN_INACTIVE`、`CONFIGURATION_CONFLICT_FAILED` 等）

---

## 规则 7.8：新增分支禁止返回 9200007，使用 9200016 或更详细错误码

**错误根因**: `SYSTEM_ABNORMALLY` (9200007) 是过于笼统的系统异常码，应用无法据此判断具体失败原因，也无法进行针对性处理（重试、提示用户、修正参数等）。新增代码分支应返回 `EXECUTE_TIME_OUT` (9200016) 或更详细的业务错误码。

**选择原则**:
- **应用无法处理的系统内部异常** → 返回 `EXECUTE_TIME_OUT` (9200016)（如 Proxy 为 null、IPC 失败、系统服务未就绪）
- **有具体业务含义的失败** → 返回更详细的错误码（如 `DOCK_APP_NOT_INSTALLED`、`ABILITY_NOT_EXIST` 等），便于指导应用问题定位

**来源**:
- `0ecff7a7` — `SYSTEM_ABNORMALLY` (9200007) 替换为 `EXECUTE_TIME_OUT` (9200016)；`PARAM_ERROR` (401) 替换为 `PARAMETER_VERIFICATION_FAILED` (9200012)。
- `b2a7f2fb` — `SYSTEM_ABNORMALLY` 替换为 `PARAMETER_VERIFICATION_FAILED`（更详细错误码）。
- `fc3c0f4a` — `PARAM_ERROR` 替换为 `EXECUTE_TIME_OUT`。

**错误写法**:
```cpp
// 新增分支返回笼统的 9200007
ErrCode XxxPlugin::OnHandlePolicy(...) {
    auto proxy = GetXxxProxy();
    if (proxy == nullptr) {
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;  // 9200007，过于笼统
    }
    int32_t ret = proxy->DoSomething();
    if (ret != ERR_OK) {
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;  // 9200007，应用无法定位
    }
}
```

**正确写法**:
```cpp
ErrCode XxxPlugin::OnHandlePolicy(...) {
    auto proxy = GetXxxProxy();
    if (proxy == nullptr) {
        return EdmReturnErrCode::EXECUTE_TIME_OUT;  // 9200016，系统异常兜底
    }
    int32_t ret = proxy->DoSomething();
    if (ret != ERR_OK) {
        return EdmReturnErrCode::ABILITY_NOT_EXIST;  // 9200015，更详细，应用可据此处理
    }
}
```

**错误码选择决策表**:
| 场景 | 错误码 | 值 | 理由 |
|------|--------|-----|------|
| Proxy/Service 为 null | `EXECUTE_TIME_OUT` | 9200016 | 系统内部异常，应用无法处理 |
| IPC 调用失败/无响应 | `EXECUTE_TIME_OUT` | 9200016 | 系统内部异常 |
| 参数业务校验失败 | `PARAMETER_VERIFICATION_FAILED` | 9200012 | 应用可修正参数 |
| 账号不存在 | `UID_INVALID` | 9200006 | 应用可检查账号 |
| 应用未安装 | `DOCK_APP_NOT_INSTALLED` | 9201015 | 应用可安装后重试 |
| Ability 不存在 | `ABILITY_NOT_EXIST` | 9200015 | 应用可检查 Ability |
| 配置冲突 | `CONFIGURATION_CONFLICT_FAILED` | 9200010 | 应用可调整配置 |
| 其他无法分类的内部异常 | `EXECUTE_TIME_OUT` | 9200016 | 最后兜底 |

**禁止滥用 `EXECUTE_TIME_OUT` (9200016)**:

9200016 仅用于**应用无法处理的系统内部异常**（Proxy 为 null、IPC 失败、系统服务未就绪），当 `edm_errors.h` 中存在更贴切的错误码时，必须使用更具体的错误码，禁止把 9200016 当万能码。

| 场景 | 禁止 | 应使用 | 理由 |
|------|------|--------|------|
| Proxy/Service 为 null | — | `EXECUTE_TIME_OUT` (9200016) | ✅ 系统内部异常，无更具体码 |
| IPC 超时/无响应 | — | `EXECUTE_TIME_OUT` (9200016) | ✅ 真正的超时 |
| 安装失败-磁盘不足 | ~~9200016~~ | `INSTALL_APP_INSUFFICIENT_DISK_SPACE` (9201022) | 有专门的磁盘码 |
| 安装失败-签名错误 | ~~9200016~~ | `INSTALL_APP_SIGNATURE_VERIFY_FAILED` (9201025) | 有专门的签名码 |
| 安装失败-解析失败 | ~~9200016~~ | `INSTALL_APP_PARSE_FAILED` (9201024) | 有专门的解析码 |
| 以太网配置失败 | ~~9200016~~ | `ETHERNET_CONFIGURATION_FAILED` (9201010) | 有专门的配置码 |
| 证书管理失败 | ~~9200016~~ | `MANAGED_CERTIFICATE_FAILED` (9201001) | 有专门的证书码 |
| 启动 Ability 失败 | ~~9200016~~ | `START_ABILITY_FAILED` (9200014) | 有专门的启动码 |
| 非企业设备 | ~~9200016~~ | `NOT_ENTERPRISE_DEVICE` (9200018) | 有专门的设备码 |
| 凭证校验失败 | ~~9200016~~ | `CHECK_CREDENTIAL_FAILED` (9200017) | 有专门的凭证码 |
| SIM 卡激活失败 | ~~9200016~~ | `ACTIVE_SIM_FAILED` (9201017) | 有专门的 SIM 码 |
| 切换默认数据卡失败 | ~~9200016~~ | `SET_DEFAULT_DATA_SIM_FAILED` (9201020) | 有专门的 SIM 码 |

**检查清单**:
- [ ] 新增代码分支禁止返回 `SYSTEM_ABNORMALLY` (9200007)
- [ ] 审查现有 9200007 的使用，逐个评估是否能替换为更详细错误码
- [ ] 判断原则：应用是否能处理？能 → 返回具体错误码；不能 → 返回 `EXECUTE_TIME_OUT` (9200016)
- [ ] `SYSTEM_ABNORMALLY` (9200007) 仅保留在历史兼容场景，新增分支不得使用
- [ ] 使用 9200016 前，先查 `edm_errors.h` 是否有更贴切的错误码（如 `INSTALL_APP_*`、`ETHERNET_CONFIGURATION_FAILED`、`START_ABILITY_FAILED` 等）

---

## 规则 7.9：异步 API 的非 401 错误码必须通过异步方式返回

**错误根因**: 异步 API（使用 `AddonMethodAdapter`/`AddonMethodAdapterNew` + Promise/Callback）在参数校验通过后，如果 Service 层返回错误码，必须通过异步回调（Promise reject / callback error）返回给应用。如果同步 `napi_throw`，会导致：
1. Promise 回调不触发，应用侧 `.catch()` / `.then()` 无法捕获错误
2. 应用侧 UI 线程被阻塞

**关键区分**:
- **401 (参数错误)**: **同步** `napi_throw` 返回 — 参数错误时异步框架尚未启动
- **非 401 (业务错误)**: **异步** Promise reject / callback error 返回 — 业务错误在异步执行过程中产生

**来源**: `48ca5c49` — Control panel 接口未设 `isAsync = true`，参数错误同步返回导致 UI 阻塞。

**错误写法**:
```cpp
// 异步接口中，Service 层错误同步 napi_throw
napi_value XxxAddon::AsyncMethod(napi_env env, napi_callback_info info) {
    // ... 参数校验通过，应启动异步流程 ...
    int32_t ret = proxy->GetPolicy(data, reply);
    if (ret != ERR_OK) {
        napi_throw(env, CreateError(env, ret));  // 错误！同步抛出非 401
        return nullptr;  // Promise 回调不触发
    }
    // ... 启动异步 ...
}
```

**正确写法**:
```cpp
// 401 同步返回，非 401 异步返回
napi_value XxxAddon::AsyncMethod(napi_env env, napi_callback_info info) {
    // 参数校验 — 401 同步返回
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr));
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_TWO, "parameter count error");
    // 401 已通过 napi_throw 同步返回，若到此处说明参数校验通过

    // 业务执行 — 非 401 通过异步回调返回
    AddonMethodSign addonMethodSign;
    addonMethodSign.isAsync = true;  // 标记为异步
    return AddonMethodAdapterNew(env, info, addonMethodSign, NativeAsyncMethod,
        NativeCallbackComplete);  // 错误码通过 Promise reject / callback error 异步返回
}

// Native 回调中返回错误码
void NativeCallbackComplete(napi_env env, napi_status status, AsyncCallbackInfo *info) {
    if (info->ret != ERR_OK) {
        napi_reject_deferred(env, info->deferred,
            CreateError(env, info->ret, info->errcodeType));  // 异步 reject
    } else {
        napi_resolve_deferred(env, info->deferred, result);
    }
}
```

**同步 vs 异步错误码返回方式**:
| 错误码类型 | 返回方式 | API 类型 | 机制 |
|-----------|---------|---------|------|
| 401 (参数错误) | **同步** | 同步/异步 API 均可 | `napi_throw` / `ASSERT_AND_THROW_PARAM_ERROR` |
| 非 401 (业务错误) | **异步** | 异步 API | `napi_reject_deferred` / callback error |
| 非 401 (业务错误) | **同步** | 同步 API | `napi_throw` |

**检查清单**:
- [ ] 异步 API（Promise/Callback）中，参数校验失败 → 同步 `napi_throw` 返回 401
- [ ] 异步 API 中，Service/Plugin 层返回的非 401 错误码 → 通过 `napi_reject_deferred` / callback error 异步返回
- [ ] 确认 `AddonMethodSign.isAsync` 设置正确
- [ ] 禁止在异步流程启动后使用 `napi_throw` 同步抛出非 401 错误码
- [ ] 测试：异步接口返回错误时，验证 Promise `.catch()` / callback error 能正常接收

---

## 规则 7.10：错误码变更必须同步更新 UT 断言

**错误根因**: 实现层错误码值变更后，UT 测试中的 `EXPECT_EQ` 断言仍引用旧错误码，导致编译通过但 UT 失败。

**来源**: 2026-12-02 开发过程 — `DisconnectAppServiceExtensionAbility` 的 connectionId 不存在错误码从 `9200006`（UID_INVALID）改为 `9201075`（DISCONNECT_APP_SERVICE_EXTENSION_CONNECTION_NOT_EXIST），但 `AppServiceConnectionManagerTest.Disconnect_NotFound` 和 `EdmAbilityConnectionTest.DisconnectAppServiceExtensionAbility_DelegatesToManager` 两个 UT 仍断言 `EdmReturnErrCode::UID_INVALID`，导致 2 个 UT 失败。

**错误写法**:
```cpp
// 实现已改为返回 9201075
HWTEST_F(AppServiceConnectionManagerTest, Disconnect_NotFound_ReturnsUidInvalid, TestSize.Level1)
{
    int32_t ret = manager->DisconnectAppServiceExtensionAbility(99999);
    EXPECT_EQ(ret, EdmReturnErrCode::UID_INVALID);  // 旧错误码，已不匹配
}
```

**正确写法**:
```cpp
HWTEST_F(AppServiceConnectionManagerTest, Disconnect_NotFound_ReturnsConnectionNotExist, TestSize.Level1)
{
    int32_t ret = manager->DisconnectAppServiceExtensionAbility(99999);
    EXPECT_EQ(ret, EdmReturnErrCode::DISCONNECT_APP_SERVICE_EXTENSION_CONNECTION_NOT_EXIST);
}
```

**检查清单**:
- [ ] 变更任何方法的返回错误码后，全局搜索 UT 中对该方法的 `EXPECT_EQ` 断言
- [ ] 搜索关键词：方法名 + 旧错误码常量名（如 `UID_INVALID`）
- [ ] 测试用例名称也应同步更新（如 `ReturnsUidInvalid` → `ReturnsConnectionNotExist`）
- [ ] 变更后立即编译测试并执行 UT，确认无新增失败

---

## 规则 7.11：新增错误码必须同步添加 NAPI 错误消息

**错误根因**: 在 `edm_errors.h` 中新增错误码常量后，未在 `napi_edm_error.cpp` 的 `GetMessageFromReturncode` 映射表中添加对应消息，导致应用侧收到错误码但无错误信息（空字符串）。

**来源**: 2026-12-02 开发过程 — 新增 `CONNECT_APP_SERVICE_EXTENSION_PERMISSION_DENIED` (9201073) 等 4 个错误码后，`napi_edm_error.cpp` 中仅有 9201069/9201070/9201071 的消息映射，9201073/9201074/9201075/9201076 缺失。

**错误写法**:
```cpp
// edm_errors.h — 新增了错误码
constexpr uint32_t CONNECT_APP_SERVICE_EXTENSION_PERMISSION_DENIED = 9201073;

// napi_edm_error.cpp — 忘记添加消息映射，应用收到 9201073 但无错误信息
```

**正确写法**:
```cpp
// edm_errors.h
constexpr uint32_t CONNECT_APP_SERVICE_EXTENSION_PERMISSION_DENIED = 9201073;

// napi_edm_error.cpp — GetMessageFromReturncode 映射表中同步添加
{EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_PERMISSION_DENIED,
    "Permission denied to access the target component."},
```

**检查清单**:
- [ ] 在 `edm_errors.h` 新增错误码后，同步在 `interfaces/kits/common/src/napi_edm_error.cpp` 的 `GetMessageFromReturncode` 映射表中添加
- [ ] 消息使用英文，句末加句号，语义对应用开发者有指导意义
