# AbilityController 模式与连接 API 架构

> Ability 控制器工厂模式（AbilityController/AbilityControllerFactory/AppServiceExtensionController/UIAbilityController）、连接 API（ConnectAbility/DisconnectAbility/VerifyConnectPermission）、ConnectAbilityWithIndirectCallerInfo 错误码映射。修改 `services/edm/src/ability/` 或连接相关代码时查阅本文档。

## 架构概览

```
EnterpriseDeviceMgrAbility
  → AbilityControllerFactory::CreateAbilityController(want, userId)
    → AbilityController (基类：StartAbilityByAdmin / VerifyPermission / ConnectAbility / DisconnectAbility / VerifyConnectPermission)
      → UIAbilityController (UI 类型)
      → AppServiceExtensionController (APP_SERVICE 类型)
        → AppServiceConnectionManager (连接管理单例)
          → AppServiceConnectionStub (AbilityConnectionStub 子类)
          → ConnectAbilityWithIndirectCallerInfo (AAFwk API)
```

## 核心类

| 类 | 职责 | 代码路径 |
|---|------|---------|
| `AbilityController` | 基类，默认实现返回 INTERFACE_UNSUPPORTED 或 INVALID_TYPE | `services/edm/include/ability/ability_controller.h` |
| `AbilityControllerFactory` | 根据 Want 查询 AbilityInfo 创建对应 controller | `services/edm/include/ability/ability_controller_factory.h` |
| `AppServiceExtensionController` | APP_SERVICE 类型，实现连接/断开/权限校验 | `services/edm/include/ability/app_service_extension_controller.h` |
| `UIAbilityController` | UI 类型，实现 StartAbility | `services/edm/include/ability/ui_ability_controller.h` |
| `AppServiceConnectionManager` | 连接生命周期管理单例（connectionMap_、MapConnectSyncErrorCode） | `services/edm/include/connection/app_service_connection_manager.h` |
| `AppServiceConnectionStub` | AbilityConnectionStub 子类，OnAbilityConnectDone 仅处理成功 | `services/edm/include/connection/app_service_connection_stub.h` |

## 工厂创建流程

**代码路径**: `services/edm/src/ability/ability_controller_factory.cpp`

```
CreateAbilityController(want, userId)
  → 校验 want.bundleName/abilityName 非空
  → GetAbilityInfo(want, userId)
    → QueryAbilityInfo → UI 类型
    → QueryExtensionAbilityInfos → APP_SERVICE 类型
  → UI → UIAbilityController
  → APP_SERVICE → AppServiceExtensionController（不受 FEATURE_PC_ONLY 守卫）
  → 其他 → AbilityController（基类）
```

**注意**: 工厂层不再受 `FEATURE_PC_ONLY` 宏守卫，APP_SERVICE 类型始终创建 `AppServiceExtensionController`。连接/断开能力由 controller 内部方法通过 `FEATURE_PHONE_PAD_ONLY` 宏守卫。

## ConnectAbilityWithIndirectCallerInfo 错误码映射

**代码路径**: `services/edm/src/connection/app_service_connection_manager.cpp` — `MapConnectSyncErrorCode` 成员方法

连接失败错误码通过 `ConnectAbilityWithIndirectCallerInfo` 返回值同步获取（不通过 `OnAbilityConnectDone` 的 resultCode），使用 `std::map` 查找替 if-else：

| AAFWK 内部码 | 常量名 | EDM 错误码 | 含义 |
|-------------|--------|-----------|------|
| 2097152 | RESOLVE_ABILITY_ERR | 9200015 | ability 不存在（复用 ABILITY_NOT_EXIST） |
| 2097202 | ERR_WRONG_INTERFACE_CALL | 9201070 | 类型无效 |
| 2097179 | ERR_ABILITY_NOT_VISIBLE | 9201071 | 不可见 |
| 2097208 | ERR_PERMISSION_DENIED | 9201073 | 缺少目标组件访问权限 |
| 2097333 | ERR_ABILITY_NOT_ACTIVE | 9201074 | 目标组件未激活 |
| 其他 | — | 9201069 | 连接失败（通用） |

### 断开连接错误码

| 来源 | EDM 错误码 | 含义 |
|------|-----------|------|
| connectionMap_ 未找到 connectionId | 9201075 | 连接不存在 |
| DisconnectAbility 返回 2097161 (CONNECTION_NOT_EXIST) | 9201075 | 连接不存在 |
| DisconnectAbility 返回其他错误 | 9201076 | 断开连接失败 |

### 关键规则

1. **ConnectCallback 无 onFailed**：失败结果通过 `ConnectAbilityWithIndirectCallerInfo` 返回值同步获取并映射为 EDM 异常后通过 API 抛出，不通过 `OnAbilityConnectDone` 的 resultCode 返回
2. **OnAbilityConnectDone 仅处理成功**：`resultCode == 0` 时调 `OnConnect`，非零时不处理（错误已在同步返回值中处理）
3. **IndirectCallerInfo 由 controller 内部获取**：调用方（EnterpriseDeviceMgrAbility）无需感知，`AppServiceExtensionController::ConnectAbility` 内部通过 `IPCSkeleton` 获取 tokenId/uid/pid

## VerifyConnectPermission 权限校验

**代码路径**: `services/edm/src/ability/app_service_extension_controller.cpp`

`EnterpriseDeviceMgrAbility` 在调 `ConnectAbility` 前先调 `controller->VerifyConnectPermission(bundleName)`：

| 场景 | 返回错误码 |
|------|-----------|
| 目标组件是本应用（callerName == bundleName） | ERR_OK |
| 非本应用且不可见 | 9201071 (NOT_VISIBLE) |
| 非本应用、可见、声明权限但调用方未申请 | 9201073 (PERMISSION_DENIED) |
| 非本应用、可见、无声明权限或权限通过 | ERR_OK |
| 非 AppServiceExtension 组件（基类默认） | 9201070 (INVALID_TYPE) |

## FEATURE_PHONE_PAD_ONLY 宏守卫

| 位置 | 宏 | 行为 |
|------|-----|------|
| `AbilityControllerFactory` | 无（已移除 FEATURE_PC_ONLY） | APP_SERVICE 类型始终创建 controller |
| `AppServiceExtensionController::ConnectAbility` | `FEATURE_PHONE_PAD_ONLY` | 非 phone或pad 设备返回 INTERFACE_UNSUPPORTED (801) |
| `AppServiceExtensionController::DisconnectAbility` | `FEATURE_PHONE_PAD_ONLY` | 非 phone或pad 设备返回 INTERFACE_UNSUPPORTED (801) |
| `services/edm/BUILD.gn:204` | `enterprise_device_management_feature_phone_pad_only` | 控制是否定义 FEATURE_PHONE_PAD_ONLY |
| `common/config/common.gni:21` | `enterprise_device_management_feature_phone_pad_only = true` | 默认开启 |

## DisconnectAbility (AAFwk) 可能返回的错误码

分析自 `/foundation/ability/ability_runtime/services/abilitymgr/src/`：

| 错误码值 | 常量名 | 场景 |
|---------|--------|------|
| 0 | ERR_OK | 成功 |
| -1 | ERR_INVALID_VALUE | connect 为 null / abilityRecord 为 null / targetService 为 null |
| 2097161 | CONNECTION_NOT_EXIST | 连接记录不存在（已断开或从未连接） |
| 2097162 | INVALID_CONNECTION_STATE | 连接状态非 CONNECTED |
| 2097164 | CONNECTION_TIMEOUT | 断开超时（异步，不直接返回） |
| 2097167 | INNER_ERR | 服务内部错误 |
| 2097306 | CONNECT_MAMAGER_NOT_FIND_BY_USERID | 用户对应的连接管理器未找到 |

EDM 侧仅映射 `CONNECTION_NOT_EXIST`（2097161）为 9201075，其他失败统一为 9201076。
