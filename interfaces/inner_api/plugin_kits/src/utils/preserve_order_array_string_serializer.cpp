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

#include "preserve_order_array_string_serializer.h"

#include <unordered_set>

#include "array_string_serializer.h"

namespace OHOS {
namespace EDM {

bool PreserveOrderArrayStringSerializer::Deserialize(const std::string &jsonString,
    std::vector<std::string> &dataObj)
{
    return ArrayStringSerializer::GetInstance()->Deserialize(jsonString, dataObj);
}

bool PreserveOrderArrayStringSerializer::Serialize(const std::vector<std::string> &dataObj,
    std::string &jsonString)
{
    return ArrayStringSerializer::GetInstance()->Serialize(dataObj, jsonString);
}

bool PreserveOrderArrayStringSerializer::GetPolicy(MessageParcel &data, std::vector<std::string> &result)
{
    std::vector<std::string> raw;
    if (!data.ReadStringVector(&raw)) {
        return false;
    }

    result.clear();
    result.reserve(raw.size());

    std::unordered_set<std::string> seen;
    for (auto &item : raw) {
        if (seen.insert(item).second) {
            result.push_back(std::move(item));
        }
    }
    return true;
}

bool PreserveOrderArrayStringSerializer::WritePolicy(MessageParcel &reply, std::vector<std::string> &result)
{
    return ArrayStringSerializer::GetInstance()->WritePolicy(reply, result);
}

bool PreserveOrderArrayStringSerializer::MergePolicy(std::vector<std::vector<std::string>> &data,
    std::vector<std::string> &result)
{
    result.clear();
    std::unordered_set<std::string> seen;
    for (auto &items : data) {
        for (auto &item : items) {
            if (seen.insert(item).second) {
                result.push_back(item);
            }
        }
    }
    return true;
}
} // namespace EDM
} // namespace OHOS
