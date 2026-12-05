/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef SERVICES_EDM_INCLUDE_UTILS_PRESERVE_ORDER_ARRAY_STRING_SERIALIZER_H
#define SERVICES_EDM_INCLUDE_UTILS_PRESERVE_ORDER_ARRAY_STRING_SERIALIZER_H

#include <string>
#include <vector>

#include "ipolicy_serializer.h"
#include "singleton.h"

namespace OHOS {
namespace EDM {
// 保序字符串数组序列化器。
// GetPolicy 保留调用方传入顺序；重复项按首次出现保留，不做字典序排序。
class PreserveOrderArrayStringSerializer : public IPolicySerializer<std::vector<std::string>>,
    public DelayedSingleton<PreserveOrderArrayStringSerializer> {
public:
    bool Deserialize(const std::string &jsonString, std::vector<std::string> &dataObj) override;
    bool Serialize(const std::vector<std::string> &dataObj, std::string &jsonString) override;
    bool GetPolicy(MessageParcel &data, std::vector<std::string> &result) override;
    bool WritePolicy(MessageParcel &reply, std::vector<std::string> &result) override;
    bool MergePolicy(std::vector<std::vector<std::string>> &data,
        std::vector<std::string> &result) override;
};
} // namespace EDM
} // namespace OHOS
#endif
