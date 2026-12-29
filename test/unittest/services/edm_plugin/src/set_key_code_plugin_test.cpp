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

#include <gtest/gtest.h>

#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "ipolicy_manager.h"
#include "iplugin_event_subscribe_manager.h"
#include "key_code.h"
#include "message_parcel.h"
#include "edm_constants.h"
#include "utils.h"

#define private public
#define protected public
#include "set_key_code_plugin.h"
#undef private
#undef protected

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
namespace {
constexpr int32_t MERGE_TEST_USER_ID = 100;
const std::string MERGE_TEST_ADMIN_A = "com.edm.keycode.adminA";
const std::string MERGE_TEST_ADMIN_B = "com.edm.keycode.adminB";
const std::string MERGE_TEST_ADMIN_C = "com.edm.keycode.adminC";
const std::string MERGE_DATA_DPAD_UP_CUSTOM = "[{\"keyCode\":7,\"keyPolicy\":1}]";
const std::string MERGE_DATA_TWO_KEYS = "[{\"keyCode\":7,\"keyPolicy\":1},{\"keyCode\":8,\"keyPolicy\":0}]";
const std::string MERGE_DATA_OTHER_TWO_KEYS = "[{\"keyCode\":7,\"keyPolicy\":0},{\"keyCode\":9,\"keyPolicy\":1}]";
const std::string EXPECTED_MERGED_THREE_KEYS =
    "[{\"keyCode\":7,\"keyPolicy\":0},{\"keyCode\":8,\"keyPolicy\":0},{\"keyCode\":9,\"keyPolicy\":1}]";
const std::string MERGE_DATA_NON_OBJECT_ITEM = "[{\"keyCode\":7,\"keyPolicy\":1},2]";
const std::string MERGE_DATA_INVALID_KEY_CODE = "[{\"keyCode\":\"7\",\"keyPolicy\":1}]";
const std::string MERGE_DATA_MISSING_KEY_CODE = "[{\"keyPolicy\":1}]";
const std::string MERGE_DATA_MISSING_KEY_POLICY = "[{\"keyCode\":7}]";

class FakeKeyCodePolicyManager : public IPolicyManager {
public:
    ErrCode GetAdminByPolicyName(const std::string &policyName, AdminValueItemsMap &adminValueItems,
        int32_t userId) override
    {
        queriedPolicyName = policyName;
        queriedUserId = userId;
        adminValueItems = adminValues;
        return ERR_OK;
    }

    AdminValueItemsMap adminValues;
    std::string queriedPolicyName;
    int32_t queriedUserId = -1;
};

class ScopedKeyCodePolicyManager {
public:
    explicit ScopedKeyCodePolicyManager(IPolicyManager *manager)
        : savedManager_(IPolicyManager::policyManagerInstance_)
    {
        IPolicyManager::policyManagerInstance_ = manager;
    }

    ~ScopedKeyCodePolicyManager()
    {
        IPolicyManager::policyManagerInstance_ = savedManager_;
    }

private:
    IPolicyManager *savedManager_;
};
} // namespace

class SetKeyCodePluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);

    static void TearDownTestSuite(void);
};

void SetKeyCodePluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void SetKeyCodePluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
}

/**
 * @tc.name: TestOnHandlePolicy
 * @tc.desc: Test SetKeyCodePlugin::OnHandlePolicy returns unsupported.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestOnHandlePolicy, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(1);
    SetKeyCodePlugin plugin;
    HandlePolicyData handlePolicyData{"", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::SET_KEY_CODE_POLICYS);
    ErrCode ret = plugin.OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestOnGetPolicy
 * @tc.desc: Test SetKeyCodePlugin::OnGetPolicy returns unsupported.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestOnGetPolicy, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    std::string policyData;
    SetKeyCodePlugin plugin;
    ErrCode ret = plugin.OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestOnAdminRemove
 * @tc.desc: Test SetKeyCodePlugin::OnAdminRemove returns unsupported.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestOnAdminRemove, TestSize.Level1)
{
    SetKeyCodePlugin plugin;
    ErrCode ret = plugin.OnAdminRemove("testAdmin", "{}", "{}", DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestSetOtherModulePolicy
 * @tc.desc: Test SetKeyCodePlugin policy handlers return unsupported.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestSetOtherModulePolicy, TestSize.Level1)
{
    SetKeyCodePlugin plugin;
    std::vector<KeyCustomization> keyCustomizations;
    std::vector<KeyCustomization> currentData;
    std::vector<KeyCustomization> mergeData;
    ErrCode ret = plugin.OnSetPolicy(keyCustomizations, currentData, mergeData);
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);

    std::vector<int> keyCodes;
    ret = plugin.OnRemovePolicy(keyCodes, currentData, mergeData);
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);

    ret = plugin.SetOtherModulePolicy(keyCustomizations);
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestOnOtherServiceStartForAdmin
 * @tc.desc: Test SetKeyCodePlugin::OnOtherServiceStartForAdmin is a no-op.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestOnOtherServiceStartForAdmin, TestSize.Level1)
{
    SetKeyCodePlugin plugin;
    plugin.OnOtherServiceStartForAdmin("testAdmin", DEFAULT_USER_ID);
    EXPECT_EQ(plugin.GetCode(), EdmInterfaceCode::SET_KEY_CODE_POLICYS);
}

/**
 * @tc.name: TestPluginAttributes
 * @tc.desc: Test SetKeyCodePlugin policy code and policy name.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestPluginAttributes, TestSize.Level1)
{
    SetKeyCodePlugin plugin;
    EXPECT_EQ(plugin.GetPolicyName(), PolicyName::POLICY_SET_KEY_CODE);
}

/**
 * @tc.name: TestExtendedKeyCodeValues
 * @tc.desc: Test extended KeyCode enum values for PC keyboard keys.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestExtendedKeyCodeValues, TestSize.Level1)
{
    EXPECT_EQ(static_cast<int32_t>(KeyCode::FN), 6);
    EXPECT_EQ(static_cast<int32_t>(KeyCode::DPAD_UP), 7);
    EXPECT_EQ(static_cast<int32_t>(KeyCode::DPAD_DOWN), 8);
    EXPECT_EQ(static_cast<int32_t>(KeyCode::DPAD_LEFT), 9);
    EXPECT_EQ(static_cast<int32_t>(KeyCode::DPAD_RIGHT), 10);
    EXPECT_EQ(static_cast<int32_t>(KeyCode::DPAD_CENTER), 11);
    EXPECT_EQ(static_cast<int32_t>(KeyCode::BRIGHTNESS_UP), 12);
    EXPECT_EQ(static_cast<int32_t>(KeyCode::BRIGHTNESS_DOWN), 13);
    EXPECT_EQ(static_cast<int32_t>(KeyCode::ESCAPE), 14);
    EXPECT_EQ(static_cast<int32_t>(KeyCode::F1), 15);
    EXPECT_EQ(static_cast<int32_t>(KeyCode::F12), 26);
}

/**
 * @tc.name: TestOnSetPolicyWithExtendedKeyCode
 * @tc.desc: Test OnSetPolicy with extended KeyCode still returns unsupported.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestOnSetPolicyWithExtendedKeyCode, TestSize.Level1)
{
    SetKeyCodePlugin plugin;
    std::vector<KeyCustomization> keyCustomizations;
    KeyCustomization item;
    item.keyCode = static_cast<int32_t>(KeyCode::F1);
    item.keyPolicy = static_cast<int32_t>(KeyPolicy::INTERCEPTION);
    keyCustomizations.push_back(item);
    item.keyCode = static_cast<int32_t>(KeyCode::ESCAPE);
    item.keyPolicy = static_cast<int32_t>(KeyPolicy::CUSTOM);
    keyCustomizations.push_back(item);

    std::vector<KeyCustomization> currentData;
    std::vector<KeyCustomization> mergeData;
    ErrCode ret = plugin.OnSetPolicy(keyCustomizations, currentData, mergeData);
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestOnRemovePolicyWithExtendedKeyCode
 * @tc.desc: Test OnRemovePolicy with extended KeyCode still returns unsupported.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestOnRemovePolicyWithExtendedKeyCode, TestSize.Level1)
{
    SetKeyCodePlugin plugin;
    std::vector<int> keyCodes = {
        static_cast<int>(KeyCode::FN),
        static_cast<int>(KeyCode::F12),
        static_cast<int>(KeyCode::BRIGHTNESS_UP),
    };
    std::vector<KeyCustomization> currentData;
    std::vector<KeyCustomization> mergeData;
    ErrCode ret = plugin.OnRemovePolicy(keyCodes, currentData, mergeData);
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestGetOthersMergePolicyData
 * @tc.desc: GetOthersMergePolicyData with no other admin data returns OK and empty string.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestGetOthersMergePolicyData, TestSize.Level1)
{
    SetKeyCodePlugin plugin;
    std::string othersMergePolicyData;
    ErrCode ret = plugin.GetOthersMergePolicyData("testAdmin", DEFAULT_USER_ID, othersMergePolicyData);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(othersMergePolicyData.empty());
}

/**
 * @tc.name: TestGetOthersMergePolicyDataExcludesSelf
 * @tc.desc: GetOthersMergePolicyData skips the admin itself and clears stale output.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestGetOthersMergePolicyDataExcludesSelf, TestSize.Level1)
{
    FakeKeyCodePolicyManager policyManager;
    policyManager.adminValues[MERGE_TEST_ADMIN_A] = MERGE_DATA_DPAD_UP_CUSTOM;
    ScopedKeyCodePolicyManager scopedManager(&policyManager);

    SetKeyCodePlugin plugin;
    std::string othersMergePolicyData = "stale";
    ErrCode ret = plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(othersMergePolicyData.empty());
    EXPECT_EQ(policyManager.queriedPolicyName, std::string(PolicyName::POLICY_SET_KEY_CODE));
    EXPECT_EQ(policyManager.queriedUserId, MERGE_TEST_USER_ID);
}

/**
 * @tc.name: TestGetOthersMergePolicyDataSingleAdmin
 * @tc.desc: GetOthersMergePolicyData returns the other admin's policy data when only one admin exists.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestGetOthersMergePolicyDataSingleAdmin, TestSize.Level1)
{
    FakeKeyCodePolicyManager policyManager;
    policyManager.adminValues[MERGE_TEST_ADMIN_B] = MERGE_DATA_DPAD_UP_CUSTOM;
    ScopedKeyCodePolicyManager scopedManager(&policyManager);

    SetKeyCodePlugin plugin;
    std::string othersMergePolicyData;
    ErrCode ret = plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(othersMergePolicyData, MERGE_DATA_DPAD_UP_CUSTOM);
}

/**
 * @tc.name: TestGetOthersMergePolicyDataTakesMinPolicy
 * @tc.desc: GetOthersMergePolicyData merges same keyCode across admins with the smaller keyPolicy.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestGetOthersMergePolicyDataTakesMinPolicy, TestSize.Level1)
{
    FakeKeyCodePolicyManager policyManager;
    policyManager.adminValues[MERGE_TEST_ADMIN_B] = MERGE_DATA_TWO_KEYS;
    policyManager.adminValues[MERGE_TEST_ADMIN_C] = MERGE_DATA_OTHER_TWO_KEYS;
    ScopedKeyCodePolicyManager scopedManager(&policyManager);

    SetKeyCodePlugin plugin;
    std::string othersMergePolicyData;
    ErrCode ret = plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(othersMergePolicyData, EXPECTED_MERGED_THREE_KEYS);
}

/**
 * @tc.name: TestGetOthersMergePolicyDataSkipsEmptyValue
 * @tc.desc: GetOthersMergePolicyData skips admins whose policy value is empty.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestGetOthersMergePolicyDataSkipsEmptyValue, TestSize.Level1)
{
    FakeKeyCodePolicyManager policyManager;
    policyManager.adminValues[MERGE_TEST_ADMIN_B] = "";
    policyManager.adminValues[MERGE_TEST_ADMIN_C] = MERGE_DATA_DPAD_UP_CUSTOM;
    ScopedKeyCodePolicyManager scopedManager(&policyManager);

    SetKeyCodePlugin plugin;
    std::string othersMergePolicyData;
    ErrCode ret = plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(othersMergePolicyData, MERGE_DATA_DPAD_UP_CUSTOM);

    policyManager.adminValues.erase(MERGE_TEST_ADMIN_C);
    othersMergePolicyData = "stale";
    ret = plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(othersMergePolicyData.empty());
}

/**
 * @tc.name: TestGetOthersMergePolicyDataEmptyArray
 * @tc.desc: GetOthersMergePolicyData accepts an empty JSON array and returns an empty string.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestGetOthersMergePolicyDataEmptyArray, TestSize.Level1)
{
    FakeKeyCodePolicyManager policyManager;
    policyManager.adminValues[MERGE_TEST_ADMIN_B] = "[]";
    ScopedKeyCodePolicyManager scopedManager(&policyManager);

    SetKeyCodePlugin plugin;
    std::string othersMergePolicyData = "stale";
    ErrCode ret = plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(othersMergePolicyData.empty());
}

/**
 * @tc.name: TestGetOthersMergePolicyDataInvalidJsonFormat
 * @tc.desc: GetOthersMergePolicyData returns ERR_EDM_OPERATE_JSON when another admin's data is not a JSON array.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestGetOthersMergePolicyDataInvalidJsonFormat, TestSize.Level1)
{
    FakeKeyCodePolicyManager policyManager;
    policyManager.adminValues[MERGE_TEST_ADMIN_B] = "{not_array";
    ScopedKeyCodePolicyManager scopedManager(&policyManager);

    SetKeyCodePlugin plugin;
    std::string othersMergePolicyData;
    EXPECT_EQ(plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData),
        ERR_EDM_OPERATE_JSON);

    policyManager.adminValues[MERGE_TEST_ADMIN_B] = "{\"keyCode\":7}";
    EXPECT_EQ(plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData),
        ERR_EDM_OPERATE_JSON);
}

/**
 * @tc.name: TestGetOthersMergePolicyDataInvalidItemType
 * @tc.desc: GetOthersMergePolicyData returns ERR_EDM_OPERATE_JSON when keyCode or keyPolicy is not a number.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestGetOthersMergePolicyDataInvalidItemType, TestSize.Level1)
{
    FakeKeyCodePolicyManager policyManager;
    policyManager.adminValues[MERGE_TEST_ADMIN_B] = "[{\"keyCode\":7,\"keyPolicy\":\"custom\"}]";
    ScopedKeyCodePolicyManager scopedManager(&policyManager);

    SetKeyCodePlugin plugin;
    std::string othersMergePolicyData;
    EXPECT_EQ(plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData),
        ERR_EDM_OPERATE_JSON);
}

/**
 * @tc.name: TestGetOthersMergePolicyDataSkipsNonObjectItem
 * @tc.desc: GetOthersMergePolicyData skips non-object array items and keeps the valid ones.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestGetOthersMergePolicyDataSkipsNonObjectItem, TestSize.Level1)
{
    FakeKeyCodePolicyManager policyManager;
    policyManager.adminValues[MERGE_TEST_ADMIN_B] = MERGE_DATA_NON_OBJECT_ITEM;
    ScopedKeyCodePolicyManager scopedManager(&policyManager);

    SetKeyCodePlugin plugin;
    std::string othersMergePolicyData;
    ErrCode ret = plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(othersMergePolicyData, MERGE_DATA_DPAD_UP_CUSTOM);
}

/**
 * @tc.name: TestGetOthersMergePolicyDataInvalidKeyCodeType
 * @tc.desc: GetOthersMergePolicyData returns ERR_EDM_OPERATE_JSON when keyCode is not a number.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestGetOthersMergePolicyDataInvalidKeyCodeType, TestSize.Level1)
{
    FakeKeyCodePolicyManager policyManager;
    policyManager.adminValues[MERGE_TEST_ADMIN_B] = MERGE_DATA_INVALID_KEY_CODE;
    ScopedKeyCodePolicyManager scopedManager(&policyManager);

    SetKeyCodePlugin plugin;
    std::string othersMergePolicyData;
    EXPECT_EQ(plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData),
        ERR_EDM_OPERATE_JSON);
}

/**
 * @tc.name: TestGetOthersMergePolicyDataMissingKey
 * @tc.desc: GetOthersMergePolicyData returns ERR_EDM_OPERATE_JSON when keyCode or keyPolicy is missing.
 * @tc.type: FUNC
 */
HWTEST_F(SetKeyCodePluginTest, TestGetOthersMergePolicyDataMissingKey, TestSize.Level1)
{
    FakeKeyCodePolicyManager policyManager;
    policyManager.adminValues[MERGE_TEST_ADMIN_B] = MERGE_DATA_MISSING_KEY_CODE;
    ScopedKeyCodePolicyManager scopedManager(&policyManager);

    SetKeyCodePlugin plugin;
    std::string othersMergePolicyData;
    EXPECT_EQ(plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData),
        ERR_EDM_OPERATE_JSON);

    policyManager.adminValues[MERGE_TEST_ADMIN_B] = MERGE_DATA_MISSING_KEY_POLICY;
    EXPECT_EQ(plugin.GetOthersMergePolicyData(MERGE_TEST_ADMIN_A, MERGE_TEST_USER_ID, othersMergePolicyData),
        ERR_EDM_OPERATE_JSON);
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS
