# 06 - 数据解析与校验规范

> 来源 Bug: cJSON 字段强制要求、uint32_t 零值判断、默认值缺失、局部引用临时对象

## 规则 6.1：JSON 字段新增时必须向后兼容（选填而非必填）

**错误根因**: 新增 JSON 字段后，旧数据缺少该字段时反序列化直接返回失败。

**来源**: `9fec601b`（isDeviceTypeAllMatch）、`7384557d`（complexityReg/validityPeriod）。

**错误写法**:
```cpp
cJSON* complexityReg = cJSON_GetObjectItem(root_, "complexityReg");
cJSON* validityPeriod = cJSON_GetObjectItem(root_, "validityPeriod");
if (!cJSON_IsString(complexityReg) || !cJSON_IsNumber(validityPeriod)) {
    return false;  // 旧数据缺少字段直接失败
}
policy.complexityReg = cJSON_GetStringValue(complexityReg);
```

**正确写法**: 逐字段可选解析
```cpp
cJSON* complexityReg = cJSON_GetObjectItem(root_, "complexityReg");
if (cJSON_IsString(complexityReg)) {
    policy.complexityReg = cJSON_GetStringValue(complexityReg);
}
// 缺失时使用结构体默认值（空字符串）

cJSON* validityPeriod = cJSON_GetObjectItem(root_, "validityPeriod");
if (cJSON_IsNumber(validityPeriod)) {
    policy.validityPeriod = cJSON_GetNumberValue(validityPeriod);
}
// 缺失时使用默认值 0
```

**检查清单**:
- [ ] 新增 JSON 字段时，必须设计为可选（缺失时用默认值）
- [ ] 不要将新增字段和已有必填字段放在同一个 `if` 中判断
- [ ] 序列化端写入了字段，反序列化端缺失该字段不应报错
- [ ] 为每个新增字段定义合理的默认值

---

## 规则 6.2：uint32_t 零值是合法值，禁止用 `!` 判断

**来源**: `e0603405` — `uint32_t state` 的 0 值被 `!state` 误判为 false。

详见 [04-ipc-and-parcel.md 规则 4.4](./04-ipc-and-parcel.md#规则-44uint32_t-零值不能用-判断)。

**核心要求**:
```cpp
// 错误
if (!state || state > MAX) { ... }

// 正确
if (state > MAX) { ... }  // 0 是合法值，只校验上限
```

**通用规则**:
- 无符号类型（`uint32_t`, `uint64_t`, `size_t`）的 0 值通常是合法的
- 禁止用 `!value` 判断无符号类型是否为 0
- 禁止对无符号类型做 `< 0` 判断（永远为 false）

---

## 规则 6.3：默认配置值缺失时必须显式设置

**错误根因**: 网络接口配置时未设置 `routeList_`，导致网关默认为 0.0.0.0。

**来源**: `31630975` — `SetNetworkInterfaceConfigPlugin::OnHandlePolicy` 未设置 routeList。

**错误写法**:
```cpp
StaticConfiguration::ExtractNetAddrBySeparator(gateway, cfg->ipStatic_.gatewayList_);
StaticConfiguration::ExtractNetAddrBySeparator(netMask, cfg->ipStatic_.netMaskList_);
StaticConfiguration::ExtractNetAddrBySeparator(dnsServers, cfg->ipStatic_.dnsServers_);
// routeList_ 未设置，默认为空，导致网关 0.0.0.0
```

**正确写法**: 显式设置默认值
```cpp
StaticConfiguration::ExtractNetAddrBySeparator(gateway, cfg->ipStatic_.gatewayList_);
StaticConfiguration::ExtractNetAddrBySeparator(netMask, cfg->ipStatic_.netMaskList_);
StaticConfiguration::ExtractNetAddrBySeparator(dnsServers, cfg->ipStatic_.dnsServers_);
StaticConfiguration::ExtractNetAddrBySeparator(DEFAULT_IPV4_ADDR,
    cfg->ipStatic_.routeList_);  // 显式设置默认路由
```

**检查清单**:
- [ ] 所有配置对象在设置前，检查是否需要显式初始化默认值
- [ ] 网络配置（IP、网关、路由、DNS）字段之间有依赖关系，必须全部设置
- [ ] 定义默认值常量（如 `DEFAULT_IPV4_ADDR = "0.0.0.0"`）

---

## 规则 6.4：禁止返回局部对象的引用

**错误根因**: `EdmJsonBuilder &jsonBuilder` 绑定到临时对象，`AddRawJson` 操作的是已销毁的临时对象。

**来源**: `15068b50` — `GlobalProxyPlugin::OnSetPolicy` 中局部引用临时对象。

**错误写法**:
```cpp
EdmJsonBuilder &jsonBuilder = EdmJsonBuilder()
    .Add("host", host)
    .Add("port", port)
    .Build();  // 临时对象，引用悬垂
jsonBuilder.AddRawJson("httpProxy", httpProxyJson);  // 操作已销毁对象
```

**正确写法**: 使用局部变量
```cpp
EdmJsonBuilder jsonBuilder;  // 局部变量，生命周期完整
jsonBuilder.AddRawJson("httpProxy", httpProxyJson);
if (userId != -1) {
    jsonBuilder.Add("accountId", userId);
}
```

**检查清单**:
- [ ] 禁止将 `const &` 或 `&` 绑定到临时对象（右值）
- [ ] 链式调用产生的临时对象不要保存引用，直接使用或用局部变量接收
- [ ] 特别注意 `Builder()` 模式返回临时对象的场景

---

## 规则 6.5：枚举值缺失（INVALID）分支必须显式处理

**错误根因**: `Direction` 枚举的 `INVALID` 值未被处理，direction 参数不传时默认拦截规则未设置。

**来源**: `7c817559` — `SetDefaultOutputDenyChain` 只处理 `OUTPUT`。

**错误写法**:
```cpp
bool SetDefaultOutputDenyChain(Direction direction, Family family) {
    if (direction == Direction::OUTPUT) {  // 未处理 INPUT 和 INVALID
        // 设置默认规则
    }
    ...
}
```

**正确写法**: 覆盖所有可能的值
```cpp
if (direction == Direction::OUTPUT || direction == Direction::INPUT ||
    direction == Direction::INVALID) {
    // 设置默认规则
}
```

**检查清单**:
- [ ] switch/if 分支必须覆盖所有枚举值，或使用 default 分支
- [ ] 特别注意 `INVALID`/`NONE`/`UNKNOWN` 等特殊枚举值的处理
- [ ] 参数可选（可能不传）时，确认默认值（通常映射为 INVALID）的处理逻辑

---

## 规则 6.6：所有配置/策略文件读取必须设大小上限且用 `std::streamsize` 接收 `tellg()`

**错误根因**:
1. 配置文件读取无大小上限，恶意构造的大文件可能导致后续缓冲区溢出或内存耗尽。
2. `tellg()` 返回 `std::streamsize`（有符号），用 `size_t`（无符号）接收时，`-1` 被转换为巨大的正数。

**来源**: `781c5783` — `PasswordPolicyUtils::LoadConfig`、`DisallowedBluetoothProtocolsPlugin::ReadMergeDataFromFile`、`NearlinkConfigUtils::LoadConfig` 三处均存在此问题。

**错误写法**:
```cpp
inFile.seekg(0, std::ios::end);
size_t size = static_cast<size_t>(inFile.tellg());  // -1 → 巨大正数
if (size == 0) {
    return false;
}
std::string jsonStr(size, ' ');  // 可能分配巨大内存
inFile.read(&jsonStr[0], size);
```

**正确写法**:
```cpp
constexpr size_t MAX_POLICY_FILE_SIZE = 10 * 1024;  // 10KB

inFile.seekg(0, std::ios::end);
std::streamsize size = inFile.tellg();               // 有符号接收
if (size <= 0 || static_cast<size_t>(size) > MAX_POLICY_FILE_SIZE) {
    EDMLOGW("config is empty or oversized, size %{public}d", static_cast<int>(size));
    inFile.close();
    return false;
}
inFile.seekg(0, std::ios::beg);
std::string jsonStr(static_cast<size_t>(size), ' ');
inFile.read(&jsonStr[0], size);
```

**检查清单**:
- [ ] 搜索所有 `tellg()` 调用，确认返回值用 `std::streamsize`（有符号）接收，禁止 `size_t`/`uint32_t`
- [ ] 所有配置/策略文件读取必须设大小上限（建议 `MAX_POLICY_FILE_SIZE`，按业务定义 1KB~10KB）
- [ ] 校验条件为 `size <= 0 || static_cast<size_t>(size) > MAX_XXX`
- [ ] 上限常量定义在文件级 `constexpr` 或 `EdmConstants`，不要分散多处

---

## 规则 6.7：Serializer 空数据必须清空输出；Deserialize 必须在开头清空输出对象

**错误根因**:
1. `Serialize` 在数据为空时返回 `true` 但未清空 `policy` 输出参数，调用方将残留的旧策略字符串写回存储，导致已删除的策略"复活"。
2. `Deserialize` 未在开头清空 `dataObj`，如果 `policy` 为空或解析部分失败，`dataObj` 中残留上次调用的旧数据。

**来源**: `6993c2b9` — `ManageAppsSerializer`、`ManageAutoStartAppsSerializer`、`AllowedPermissionBundleSerializer`、`ClipboardSerializer`、`ManageKeepAliveAppsSerializer` 共 5 个序列化器均存在此问题。卸载最后一个应用时策略未清除。

**错误写法**:
```cpp
bool XxxSerializer::Deserialize(const std::string &policy, DataObj &dataObj)
{
    // 未清空 dataObj
    if (policy.empty()) {
        return true;  // dataObj 残留旧数据
    }
    // ... 解析 ...
}

bool XxxSerializer::Serialize(const DataObj &dataObj, std::string &policy)
{
    if (dataObj.empty()) {
        return true;  // policy 未清空，残留旧字符串
    }
    // ... 序列化 ...
}
```

**正确写法**:
```cpp
bool XxxSerializer::Deserialize(const std::string &policy, DataObj &dataObj)
{
    dataObj.clear();           // 开头清空
    if (policy.empty()) {
        return true;
    }
    // ... 解析 ...
}

bool XxxSerializer::Serialize(const DataObj &dataObj, std::string &policy)
{
    if (dataObj.empty()) {
        policy = "";           // 显式清空
        return true;
    }
    // ... 序列化 ...
}
```

**检查清单**:
- [ ] 搜索所有 `Serializer::Deserialize`，确认开头有 `dataObj.clear()`
- [ ] 搜索所有 `Serializer::Serialize`，确认 `dataObj.empty()` 分支有 `policy = ""`
- [ ] 测试用例覆盖"删除最后一个元素→Serialize→验证 policy 为空"场景
- [ ] 测试用例覆盖"Deserialize 空字符串→验证 dataObj 为空"场景
