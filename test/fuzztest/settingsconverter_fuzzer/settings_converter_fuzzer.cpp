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

#include "settings_converter_fuzzer.h"

#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

#include "common_fuzzer.h"
#include "edm_log.h"
#include "settings_menu_policy.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MAX_MENU_LIST_SIZE = 8;
constexpr size_t STRING_COUNT = MAX_MENU_LIST_SIZE;
constexpr size_t INT32_COUNT = MAX_MENU_LIST_SIZE + 1;
constexpr size_t MIN_SIZE = sizeof(int32_t) * INT32_COUNT + STRING_COUNT;
constexpr size_t MENU_COUNT_DIVISOR = MAX_MENU_LIST_SIZE + 1;

std::vector<int32_t> BuildHiddenMenuIds(const uint8_t* data, int32_t& pos, size_t size)
{
    std::vector<int32_t> hiddenIds;
    size_t count = static_cast<size_t>(CommonFuzzer::GetU32Data(data)) % MENU_COUNT_DIVISOR;
    for (size_t i = 0; i < count; i++) {
        hiddenIds.push_back(CommonFuzzer::GetU32Data(data, pos, size));
    }
    return hiddenIds;
}

std::vector<std::string> BuildHiddenMenuNames(const uint8_t* data, int32_t& pos, int32_t stringSize, size_t size)
{
    std::vector<std::string> hiddenNames;
    size_t count = static_cast<size_t>(CommonFuzzer::GetU32Data(data)) % MENU_COUNT_DIVISOR;
    for (size_t i = 0; i < count; i++) {
        hiddenNames.push_back(CommonFuzzer::GetString(data, pos, stringSize, size));
    }
    return hiddenNames;
}

void FuzzAllMenus()
{
    std::vector<int32_t> allIds;
    for (int32_t id = 0; id <= MAX_SETTINGS_MENU_ID; id++) {
        allIds.push_back(id);
        SettingsConverter::getMenuName(id);
    }
    std::vector<std::string> allNames = SettingsConverter::getHiddenMenuNames(allIds);
    SettingsConverter::getHiddenMenuIds(allNames);
    const std::vector<int32_t> invalidIds = {-1, MAX_SETTINGS_MENU_ID + 1, 100, INT32_MIN, INT32_MAX};
    SettingsConverter::getHiddenMenuNames(invalidIds);
    for (int32_t id : invalidIds) {
        SettingsConverter::getMenuName(id);
    }
    const std::vector<std::string> invalidNames = {"", "UNKNOWN_NAME", "UNKNOWN_ID_99", "wifi"};
    SettingsConverter::getHiddenMenuIds(invalidNames);
}

void FuzzSettingsConverter(const uint8_t* data, const size_t size)
{
    int32_t pos = 0;
    int32_t stringSize = (size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT;
    std::vector<int32_t> hiddenIds = BuildHiddenMenuIds(data, pos, size);
    std::vector<std::string> hiddenNames = BuildHiddenMenuNames(data, pos, stringSize, size);
    std::vector<std::string> names = SettingsConverter::getHiddenMenuNames(hiddenIds);
    SettingsConverter::getHiddenMenuIds(hiddenNames);
    SettingsConverter::getHiddenMenuIds(names);
    int32_t menuId = CommonFuzzer::GetU32Data(data, pos, size);
    SettingsConverter::getMenuName(menuId);
    FuzzAllMenus();
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return 0;
    }
    if (size < MIN_SIZE) {
        return 0;
    }
    FuzzSettingsConverter(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
