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

#include "hidden_settings_menu_plugin_test.h"

#include <gtest/gtest.h>
#include <unordered_set>
#include "edm_constants.h"
#include "edm_data_ability_utils_mock.h"
#include "edm_ipc_interface_code.h"
#include "iplugin_manager.h"
#include "settings_menu_policy.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
const std::string TEST_POLICY_DATA = "[\"1\", \"2\", \"3\"]";
const std::string TEST_ADMIN_NAME = "test_admin_name";
constexpr int32_t NEW_MENU_START_ID = 43;
constexpr int32_t NEW_MENU_COUNT = 26;

void HiddenSettingsMenuPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void HiddenSettingsMenuPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestMergePolicyData
 * @tc.desc: Test HiddenSettingsMenuPlugin::MergePolicyData
 * @tc.type: FUNC
 */
HWTEST_F(HiddenSettingsMenuPluginTest, TestMergePolicyData, TestSize.Level1)
{
    HiddenSettingsMenuPlugin plugin;
    std::string adminName = TEST_ADMIN_NAME;
    std::string policyData = TEST_POLICY_DATA;
    int32_t userId100 = 100;
    auto ret = plugin.GetOthersMergePolicyData(adminName, userId100, policyData);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestGetMenuName_AllAddedPcMenus_Success
 * @tc.desc: Verify all 26 newly added PC settings menu ids map to expected names
 * @tc.type: FUNC
 */
HWTEST_F(HiddenSettingsMenuPluginTest, TestGetMenuName_AllAddedPcMenus_Success, TestSize.Level1)
{
    const std::vector<std::string> expected = {
        "FONT_MANAGE", "USERS", "WIFI_SWITCH", "WIFI_SECURITY_CHECK", "NEARLINK",
        "BLUETOOTH_SWITCH", "LOCAL_AI_MANAGER", "ENTERPRISE_DEVICES_APPS",
        "MANAGE_ENTERPRISE_SPACES", "SMART_TEXT_SELECTION", "SHORTCUTS_GESTURES",
        "DEVELOPER_OPTIONS", "CERTIFICATION_LOGOS", "WALLET_PAY",
        "MEETIME_COMMUNICATIONS", "KEYBOARD", "MOUSE", "TOUCHPAD", "STYLUS",
        "NETWORK_WLAN", "ETHERNET", "PROXY_SETTING", "VPN", "USER_SETTINGS",
        "ADD_USER_BUTTON_KEY", "ADD_DOMAIN_USER_BUTTON_KEY",
    };
    ASSERT_EQ(MAX_SETTINGS_MENU_ID, NEW_MENU_START_ID + NEW_MENU_COUNT - 1);
    ASSERT_EQ(static_cast<size_t>(NEW_MENU_COUNT), expected.size());
    for (size_t i = 0; i < expected.size(); i++) {
        int32_t id = NEW_MENU_START_ID + static_cast<int32_t>(i);
        EXPECT_EQ(expected[i], SettingsConverter::getMenuName(id));
        EXPECT_EQ(std::vector<std::string>{expected[i]}, SettingsConverter::getHiddenMenuNames({id}));
    }
}

/**
 * @tc.name: TestGetMenuName_OutOfRangeIds_ReturnEmpty
 * @tc.desc: Verify getMenuName returns empty string for negative and overflow ids
 * @tc.type: FUNC
 */
HWTEST_F(HiddenSettingsMenuPluginTest, TestGetMenuName_OutOfRangeIds_ReturnEmpty, TestSize.Level1)
{
    EXPECT_EQ("", SettingsConverter::getMenuName(-1));
    EXPECT_EQ("", SettingsConverter::getMenuName(MAX_SETTINGS_MENU_ID + 1));
    EXPECT_EQ("", SettingsConverter::getMenuName(100));
}

/**
 * @tc.name: TestGetHiddenMenuNames_MixedValidAndInvalidIds_Success
 * @tc.desc: Verify invalid ids are skipped while valid ids keep their order
 * @tc.type: FUNC
 */
HWTEST_F(HiddenSettingsMenuPluginTest, TestGetHiddenMenuNames_MixedValidAndInvalidIds_Success, TestSize.Level1)
{
    std::vector<int32_t> ids = {-1, 0, 42, 43, MAX_SETTINGS_MENU_ID, MAX_SETTINGS_MENU_ID + 1};
    std::vector<std::string> expected = {
        "ACCOUNT_ID", "SEARCH", "FONT_MANAGE", "ADD_DOMAIN_USER_BUTTON_KEY"
    };
    EXPECT_EQ(expected, SettingsConverter::getHiddenMenuNames(ids));
}

/**
 * @tc.name: TestGetHiddenMenuNames_EmptyInput_ReturnEmpty
 * @tc.desc: Verify empty id list returns empty name list
 * @tc.type: FUNC
 */
HWTEST_F(HiddenSettingsMenuPluginTest, TestGetHiddenMenuNames_EmptyInput_ReturnEmpty, TestSize.Level1)
{
    EXPECT_TRUE(SettingsConverter::getHiddenMenuNames({}).empty());
}

/**
 * @tc.name: TestGetHiddenMenuIds_AllMenuNames_RoundTrip
 * @tc.desc: Verify id-to-name and name-to-id conversion round trip for all 69 menus
 * @tc.type: FUNC
 */
HWTEST_F(HiddenSettingsMenuPluginTest, TestGetHiddenMenuIds_AllMenuNames_RoundTrip, TestSize.Level1)
{
    std::vector<int32_t> allIds;
    allIds.reserve(static_cast<size_t>(MAX_SETTINGS_MENU_ID) + 1);
    for (int32_t id = 0; id <= MAX_SETTINGS_MENU_ID; id++) {
        allIds.push_back(id);
    }
    std::vector<std::string> names = SettingsConverter::getHiddenMenuNames(allIds);
    ASSERT_EQ(allIds.size(), names.size());
    EXPECT_EQ(allIds, SettingsConverter::getHiddenMenuIds(names));
}

/**
 * @tc.name: TestGetHiddenMenuIds_InvalidName_ReturnEmpty
 * @tc.desc: Verify unknown menu names are ignored
 * @tc.type: FUNC
 */
HWTEST_F(HiddenSettingsMenuPluginTest, TestGetHiddenMenuIds_InvalidName_ReturnEmpty, TestSize.Level1)
{
    EXPECT_TRUE(SettingsConverter::getHiddenMenuIds({"INVALID_MENU_NAME"}).empty());
}

/**
 * @tc.name: TestHiddenSettingsMenuPlugin_PolicyName_Success
 * @tc.desc: Verify HiddenSettingsMenuPlugin registers the hidden settings menu policy name
 * @tc.type: FUNC
 */
HWTEST_F(HiddenSettingsMenuPluginTest, TestHiddenSettingsMenuPlugin_PolicyName_Success, TestSize.Level1)
{
    HiddenSettingsMenuPlugin plugin;
    EXPECT_EQ(PolicyName::POLICY_HIDDEN_SETTINGS_MENU, plugin.GetPolicyName());
}

/**
 * @tc.name: TestSettingsConverter_AllMenuNamesUnique_Success
 * @tc.desc: Verify all 69 menu names are unique
 * @tc.type: FUNC
 */
HWTEST_F(HiddenSettingsMenuPluginTest, TestSettingsConverter_AllMenuNamesUnique_Success, TestSize.Level1)
{
    std::vector<int32_t> allIds;
    allIds.reserve(static_cast<size_t>(MAX_SETTINGS_MENU_ID) + 1);
    for (int32_t id = 0; id <= MAX_SETTINGS_MENU_ID; id++) {
        allIds.push_back(id);
    }
    std::vector<std::string> names = SettingsConverter::getHiddenMenuNames(allIds);
    ASSERT_EQ(allIds.size(), names.size());
    std::unordered_set<std::string> unique(names.begin(), names.end());
    EXPECT_EQ(names.size(), unique.size());
}

/**
 * @tc.name: TestGetHiddenMenuIds_CaseSensitive_Success
 * @tc.desc: Verify menu name lookup is case sensitive and repeats are preserved
 * @tc.type: FUNC
 */
HWTEST_F(HiddenSettingsMenuPluginTest, TestGetHiddenMenuIds_CaseSensitive_Success, TestSize.Level1)
{
    std::vector<std::string> mixed = {"FONT_MANAGE", "font_manage", "FONT_MANAGE", "UNKNOWN"};
    std::vector<int32_t> expected = {43, 43};
    EXPECT_EQ(expected, SettingsConverter::getHiddenMenuIds(mixed));
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
