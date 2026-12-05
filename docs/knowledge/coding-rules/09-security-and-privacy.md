# 09 - 安全与隐私规范

> 来源 Bug: PII 日志泄露、返回值隐私字段、身份信息伪造、UID 校验不兼容内部调用

## 规则 9.1：PII 数据禁止写入日志

**错误根因**: 电话号码、MAC 地址、用户名、token 等个人可识别信息（PII）写入 `EDMLOGI`/`EDMLOGE`，即使用 `%{public}s` 格式化也会在日志文件中暴露，违反隐私合规要求。

**来源**: `51695132` — `GetSmsMessagesPlugin::QuerySmsMessages` 将 `telephoneNumber` 写入 `EDMLOGI` 日志。

**错误写法**:
```cpp
EDMLOGI("QuerySmsMessages startTime=%{public}lld endTime=%{public}lld telephoneNumber=%{public}s",
    startTime, endTime, telephoneNumber.c_str());  // 电话号码泄露
```

**正确写法**: 移除 PII 或仅记录脱敏信息
```cpp
EDMLOGI("QuerySmsMessages startTime=%{public}lld endTime=%{public}lld",
    startTime, endTime);  // 不记录 telephoneNumber
```

**PII 数据清单**:
- 电话号码（telephoneNumber）
- MAC 地址（macAddress）
- 用户名（userName）
- 认证 token（authToken）
- 密码/密钥
- 应用包名（视场景，内部日志可记录，用户可见日志不记录）

**检查清单**:
- [ ] 搜索 `EDMLOGI`/`EDMLOGE`/`EDMLOGW` 中包含 `telephoneNumber`、`macAddress`、`userName`、`authToken`、`password` 的日志
- [ ] PII 数据不得作为 `%{public}s` 参数输出
- [ ] 如需调试，使用脱敏（如只记录前 3 位 + `***`）或提高日志级别为 `EDMLOGD`（默认不输出）

---

## 规则 9.2：返回值结构体禁止包含未使用的 PII 字段

**错误根因**: IPC Marshalling 结构体中包含用户名、权限等 PII 字段，即使 API 契约不需要也会被序列化并通过 IPC 传输到调用方，导致隐私信息泄露。

**来源**: `2cbdbc83` — `PathSharedData` 结构体包含 `userPathInfoList`（含 `userName` 和 `userPermission`），通过 `Marshalling` 序列化后返回给 JS 侧。

**错误写法**:
```cpp
struct UserPathInfo {
    std::string userName;       // PII
    std::string userPermission; // PII
    bool Marshalling(MessageParcel &parcel) const { ... }
};

struct PathSharedData {
    std::string shareName;
    std::string shareUri;
    std::vector<UserPathInfo> userPathInfoList;  // 不需要的 PII
    bool Marshalling(MessageParcel &parcel) const {
        parcel.WriteString(shareName);
        parcel.WriteString(shareUri);
        parcel.WriteUint32(userPathInfoList.size());
        for (const auto &u : userPathInfoList) { u.Marshalling(parcel); }  // PII 传输
        return true;
    }
};
```

**正确做法**: 移除不需要的 PII 字段及其序列化代码
```cpp
struct PathSharedData {
    std::string shareName;
    std::string shareUri;
    bool Marshalling(MessageParcel &parcel) const {
        parcel.WriteString(shareName);
        parcel.WriteString(shareUri);
        return true;
    }
};
```

**检查清单**:
- [ ] 审查所有 `Marshalling`/`Unmarshalling` 结构体，确认每个字段是否为 API 契约所需
- [ ] 移除不必要的 PII 字段（用户名、权限、路径等）
- [ ] 新增字段时评估是否包含 PII，如包含则确认 API 契约是否要求
- [ ] Addon 层 `ConvertXxxToJS` 中也移除对应字段的 JS 转换代码

---

## 规则 9.3：安全敏感操作的身份信息必须从 IPC 上下文解析，不得从入参获取

**错误根因**: 安全敏感操作（如敏感 API 通知、策略记录）的 `userId`/`appIndex`/`callerBundleName` 从调用方传入的参数获取，调用方可能传入 `DEFAULT_USER_ID` 或查询的目标用户 ID，与实际调用者的 OS 账号不匹配，导致记录关联到错误的用户。

**来源**: `bd609a85` — `SensitiveCallNotifyManager::CheckAndNotify` 接收 `userId` 入参，调用方（`EnterpriseDeviceMgrAbility`）常传 `DEFAULT_USER_ID` 或查询的目标 userId，与实际调用账号不符。

**错误写法**:
```cpp
// 调用方
SensitiveCallNotifyManager::GetInstance()->CheckAndNotify(sensitiveId, bundleName, userId);
// userId 可能是 DEFAULT_USER_ID 或目标用户，不是实际调用者

// 被调用方
void CheckAndNotify(const std::string &sensitiveId, const std::string &adminName, int32_t userId)
{
    // 直接使用入参 userId，不校验是否为真实调用者
    records_[{adminName, userId, appIndex, sensitiveId}] = ...;
}
```

**正确写法**: 从 IPC 上下文内部解析身份
```cpp
// 调用方（不传 userId）
SensitiveCallNotifyManager::GetInstance()->CheckAndNotify(sensitiveId, bundleName);

// 被调用方（内部解析）
void CheckAndNotify(const std::string &sensitiveId, const std::string &adminName)
{
    std::string tokenBundleName;
    int32_t userId = EdmConstants::DEFAULT_USER_ID;
    int32_t appIndex = 0;
    if (!ResolveCallingIdentity(tokenBundleName, userId, appIndex)) {
        EDMLOGE("resolve identity failed, skip");
        return;
    }
    records_[{adminName, userId, appIndex, sensitiveId}] = ...;
}
```

**检查清单**:
- [ ] 审查所有安全敏感操作（通知、记录、审计）的方法签名，`userId`/`appIndex` 不应作为入参
- [ ] 通过 `IPCSkeleton::GetCallingTokenID()`/`ResolveCallingIdentity()`/`GetCallingUid()` 从 IPC 上下文解析
- [ ] `ResolveCallingIdentity` 失败时跳过操作并记录错误日志
- [ ] 确认调用方不再传入 `DEFAULT_USER_ID` 或查询的目标 userId
