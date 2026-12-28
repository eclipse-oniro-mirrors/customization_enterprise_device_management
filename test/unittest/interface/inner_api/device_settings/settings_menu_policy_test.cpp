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

#include "settings_menu_policy.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <set>
#include <string>
#include <vector>

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
namespace {
constexpr int32_t FONT_MANAGE_MENU_ID = 43;
constexpr int32_t KEYBOARD_MENU_ID = 58;
constexpr int32_t ADD_DOMAIN_USER_BUTTON_KEY_MENU_ID = 68;
constexpr int32_t INVALID_MENU_ID_LOWER = -1;
constexpr int32_t INVALID_MENU_ID_UPPER = 69;
constexpr int32_t INVALID_MENU_ID_LARGE = 100;
} // namespace

class SettingsConverterTest : public testing::Test {};

/**
 * @tc.name: TestGetMenuNameCoversAllIds
 * @tc.desc: Test every settings menu id in [0, MAX_SETTINGS_MENU_ID] maps to a unique non-empty name.
 * @tc.type: FUNC
 */
HWTEST_F(SettingsConverterTest, TestGetMenuNameCoversAllIds, TestSize.Level1)
{
    std::set<std::string> names;
    for (int32_t id = 0; id <= MAX_SETTINGS_MENU_ID; ++id) {
        std::string name = SettingsConverter::getMenuName(id);
        EXPECT_FALSE(name.empty()) << "id=" << id;
        names.insert(name);
    }
    EXPECT_EQ(names.size(), static_cast<size_t>(MAX_SETTINGS_MENU_ID) + 1);
}

/**
 * @tc.name: TestGetMenuNameForNewMenus
 * @tc.desc: Test newly added settings menu enum values and their names.
 * @tc.type: FUNC
 */
HWTEST_F(SettingsConverterTest, TestGetMenuNameForNewMenus, TestSize.Level1)
{
    EXPECT_EQ(static_cast<int32_t>(SettingsMenu::FONT_MANAGE), FONT_MANAGE_MENU_ID);
    EXPECT_EQ(static_cast<int32_t>(SettingsMenu::KEYBOARD), KEYBOARD_MENU_ID);
    EXPECT_EQ(static_cast<int32_t>(SettingsMenu::ADD_DOMAIN_USER_BUTTON_KEY), ADD_DOMAIN_USER_BUTTON_KEY_MENU_ID);
    EXPECT_EQ(static_cast<int32_t>(SettingsMenu::ADD_DOMAIN_USER_BUTTON_KEY), MAX_SETTINGS_MENU_ID);
    EXPECT_EQ(SettingsConverter::getMenuName(FONT_MANAGE_MENU_ID), "FONT_MANAGE");
    EXPECT_EQ(SettingsConverter::getMenuName(KEYBOARD_MENU_ID), "KEYBOARD");
    EXPECT_EQ(SettingsConverter::getMenuName(ADD_DOMAIN_USER_BUTTON_KEY_MENU_ID), "ADD_DOMAIN_USER_BUTTON_KEY");
}

/**
 * @tc.name: TestGetMenuNameOutOfRange
 * @tc.desc: Test getMenuName returns an empty string for ids outside [0, MAX_SETTINGS_MENU_ID].
 * @tc.type: FUNC
 */
HWTEST_F(SettingsConverterTest, TestGetMenuNameOutOfRange, TestSize.Level1)
{
    EXPECT_TRUE(SettingsConverter::getMenuName(INVALID_MENU_ID_LOWER).empty());
    EXPECT_TRUE(SettingsConverter::getMenuName(INVALID_MENU_ID_UPPER).empty());
    EXPECT_TRUE(SettingsConverter::getMenuName(INVALID_MENU_ID_LARGE).empty());
    EXPECT_TRUE(SettingsConverter::getMenuName(INT32_MIN).empty());
    EXPECT_TRUE(SettingsConverter::getMenuName(INT32_MAX).empty());
}

/**
 * @tc.name: TestGetHiddenMenuNamesValidIds
 * @tc.desc: Test getHiddenMenuNames converts valid menu ids to names.
 * @tc.type: FUNC
 */
HWTEST_F(SettingsConverterTest, TestGetHiddenMenuNamesValidIds, TestSize.Level1)
{
    std::vector<int32_t> hiddenIds = {0, FONT_MANAGE_MENU_ID, KEYBOARD_MENU_ID,
        ADD_DOMAIN_USER_BUTTON_KEY_MENU_ID};
    std::vector<std::string> names = SettingsConverter::getHiddenMenuNames(hiddenIds);
    std::vector<std::string> expected = {"ACCOUNT_ID", "FONT_MANAGE", "KEYBOARD", "ADD_DOMAIN_USER_BUTTON_KEY"};
    EXPECT_EQ(names, expected);
}

/**
 * @tc.name: TestGetHiddenMenuNamesInvalidIdsSkipped
 * @tc.desc: Test getHiddenMenuNames skips ids outside the valid range.
 * @tc.type: FUNC
 */
HWTEST_F(SettingsConverterTest, TestGetHiddenMenuNamesInvalidIdsSkipped, TestSize.Level1)
{
    std::vector<int32_t> invalidIds = {INVALID_MENU_ID_LOWER, INVALID_MENU_ID_UPPER, INVALID_MENU_ID_LARGE};
    EXPECT_TRUE(SettingsConverter::getHiddenMenuNames(invalidIds).empty());

    std::vector<int32_t> mixedIds = {0, INVALID_MENU_ID_LOWER, INVALID_MENU_ID_UPPER, KEYBOARD_MENU_ID};
    std::vector<std::string> names = SettingsConverter::getHiddenMenuNames(mixedIds);
    std::vector<std::string> expected = {"ACCOUNT_ID", "KEYBOARD"};
    EXPECT_EQ(names, expected);
}

/**
 * @tc.name: TestGetHiddenMenuIdsValidNames
 * @tc.desc: Test getHiddenMenuIds converts valid menu names to ids.
 * @tc.type: FUNC
 */
HWTEST_F(SettingsConverterTest, TestGetHiddenMenuIdsValidNames, TestSize.Level1)
{
    std::vector<std::string> hiddenNames = {"FONT_MANAGE", "KEYBOARD", "ADD_DOMAIN_USER_BUTTON_KEY"};
    std::vector<int32_t> ids = SettingsConverter::getHiddenMenuIds(hiddenNames);
    std::vector<int32_t> expected = {FONT_MANAGE_MENU_ID, KEYBOARD_MENU_ID, ADD_DOMAIN_USER_BUTTON_KEY_MENU_ID};
    EXPECT_EQ(ids, expected);
}

/**
 * @tc.name: TestGetHiddenMenuIdsUnknownNamesSkipped
 * @tc.desc: Test getHiddenMenuIds skips unknown or invalid menu names.
 * @tc.type: FUNC
 */
HWTEST_F(SettingsConverterTest, TestGetHiddenMenuIdsUnknownNamesSkipped, TestSize.Level1)
{
    std::vector<std::string> invalidNames = {"", "UNKNOWN_NAME", "wifi", "UNKNOWN_ID_99"};
    EXPECT_TRUE(SettingsConverter::getHiddenMenuIds(invalidNames).empty());

    std::vector<std::string> mixedNames = {"WIFI", "UNKNOWN_NAME", "KEYBOARD"};
    std::vector<int32_t> ids = SettingsConverter::getHiddenMenuIds(mixedNames);
    std::vector<int32_t> expected = {static_cast<int32_t>(SettingsMenu::WIFI), KEYBOARD_MENU_ID};
    EXPECT_EQ(ids, expected);
}

/**
 * @tc.name: TestHiddenMenuNamesRoundTripAllIds
 * @tc.desc: Test converting all ids to names and back returns the original ids.
 * @tc.type: FUNC
 */
HWTEST_F(SettingsConverterTest, TestHiddenMenuNamesRoundTripAllIds, TestSize.Level1)
{
    std::vector<int32_t> allIds;
    for (int32_t id = 0; id <= MAX_SETTINGS_MENU_ID; ++id) {
        allIds.push_back(id);
    }
    std::vector<std::string> names = SettingsConverter::getHiddenMenuNames(allIds);
    ASSERT_EQ(names.size(), allIds.size());
    std::vector<int32_t> roundTripIds = SettingsConverter::getHiddenMenuIds(names);
    EXPECT_EQ(roundTripIds, allIds);
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS
