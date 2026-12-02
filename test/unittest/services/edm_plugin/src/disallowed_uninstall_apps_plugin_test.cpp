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

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

#define private public
#define protected public
#include "disallowed_uninstall_apps_plugin.h"
#undef protected
#undef private

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "plugin_singleton.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
const std::string TEST_APP_A = "com.edm.test.uninstallAppA";
const std::string TEST_APP_B = "com.edm.test.uninstallAppB";
const std::string TEST_APP_C = "com.edm.test.uninstallAppC";
const std::string TEST_APP_ABSENT = "com.edm.test.uninstallAbsent";
const std::string TEST_APP_PREFIX = "com.edm.test.uninstallOver";
const std::string TEST_FILL_PREFIX = "com.edm.test.uninstallFill";
const std::string TEST_NEW_APP_0 = "com.edm.test.uninstallNew0";
const std::string TEST_NEW_APP_1 = "com.edm.test.uninstallNew1";
const int32_t OVER_MAX_ERR_CODE = 9200019;
const int32_t PARAM_VERIFY_ERR_CODE = 9200012;

namespace {
std::vector<std::string> MakeApps(uint32_t count, const std::string &prefix)
{
    std::vector<std::string> apps;
    for (uint32_t i = 0; i < count; i++) {
        apps.push_back(prefix + std::to_string(i));
    }
    return apps;
}

std::vector<std::string> Sorted(std::vector<std::string> data)
{
    std::sort(data.begin(), data.end());
    return data;
}
} // namespace

class DisallowedUninstallAppsPluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);

    static void TearDownTestSuite(void);
};

void DisallowedUninstallAppsPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void DisallowedUninstallAppsPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: InitPluginAttributeTest
 * @tc.desc: Test DisallowedUninstallAppsPlugin::InitPlugin attributes (code/policyName/serializer/listeners).
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, InitPluginAttributeTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    auto pluginTemplate = std::make_shared<IPluginTemplate<DisallowedUninstallAppsPlugin,
        std::vector<std::string>>>();
    plugin.InitPlugin(pluginTemplate);
    EXPECT_EQ(pluginTemplate->GetCode(), EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS);
    EXPECT_EQ(pluginTemplate->GetPolicyName(), PolicyName::POLICY_DISALLOWED_UNINSTALL_APPS);
    EXPECT_TRUE(pluginTemplate->NeedSavePolicy());
}

/**
 * @tc.name: OnSetPolicyMergeDedupTest
 * @tc.desc: Test OnSetPolicy merges currentData/mergeData with dedup.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, OnSetPolicyMergeDedupTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> firstSet = {TEST_APP_A, TEST_APP_B};
    ErrCode ret = plugin.OnSetPolicy(firstSet, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    EXPECT_EQ(currentData, Sorted({TEST_APP_A, TEST_APP_B}));
    EXPECT_EQ(mergeData, Sorted({TEST_APP_A, TEST_APP_B}));

    std::vector<std::string> secondSet = {TEST_APP_B, TEST_APP_C};
    ret = plugin.OnSetPolicy(secondSet, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    EXPECT_EQ(currentData.size(), static_cast<size_t>(3));
    EXPECT_EQ(currentData, Sorted({TEST_APP_A, TEST_APP_B, TEST_APP_C}));
    EXPECT_EQ(mergeData, Sorted({TEST_APP_A, TEST_APP_B, TEST_APP_C}));
}

/**
 * @tc.name: OnSetPolicyEmptyRejectTest
 * @tc.desc: Test OnSetPolicy with empty data returns PARAMETER_VERIFICATION_FAILED(9200012), data unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, OnSetPolicyEmptyRejectTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    std::vector<std::string> emptyData;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    ErrCode ret = plugin.OnSetPolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(ret, PARAM_VERIFY_ERR_CODE);
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());
}

/**
 * @tc.name: OnSetPolicyOverSizeRejectTest
 * @tc.desc: Test OnSetPolicy with over-size input returns POLICY_LIST_OVER_SIZE(9200019), data unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, OnSetPolicyOverSizeRejectTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;

    std::vector<std::string> overSizeData =
        MakeApps(EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE + 1, TEST_APP_PREFIX);
    ErrCode ret = plugin.OnSetPolicy(overSizeData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
    EXPECT_EQ(ret, OVER_MAX_ERR_CODE);
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());
}

/**
 * @tc.name: OnSetPolicyExceedsCurrentAdminLimitTest
 * @tc.desc: Test OnSetPolicy returns POLICY_LIST_OVER_SIZE when data.size()+currentData.size() exceeds limit.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, OnSetPolicyExceedsCurrentAdminLimitTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;

    std::vector<std::string> fillData =
        MakeApps(EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE - 1, TEST_FILL_PREFIX);
    ErrCode ret = plugin.OnSetPolicy(fillData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(currentData.size(), static_cast<size_t>(EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE - 1));

    std::vector<std::string> newApps = {TEST_NEW_APP_0, TEST_NEW_APP_1};
    ret = plugin.OnSetPolicy(newApps, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
    EXPECT_EQ(ret, OVER_MAX_ERR_CODE);
    EXPECT_EQ(currentData.size(), static_cast<size_t>(EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE - 1));
    EXPECT_TRUE(std::find(currentData.begin(), currentData.end(), TEST_NEW_APP_0) == currentData.end());
    EXPECT_TRUE(std::find(currentData.begin(), currentData.end(), TEST_NEW_APP_1) == currentData.end());
}

/**
 * @tc.name: OnSetPolicyExceedsDeviceMergeLimitTest
 * @tc.desc: Test OnSetPolicy returns POLICY_LIST_OVER_SIZE when data.size()+mergeData.size() exceeds limit.
 *           mergeData is pre-filled (simulating other admins' policies) so the current admin's data plus
 *           the device-level merge exceeds the limit even though currentData is still small.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, OnSetPolicyExceedsDeviceMergeLimitTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    std::vector<std::string> currentData;
    /* Pre-fill mergeData to simulate device-level policies from other admins */
    std::vector<std::string> mergeData =
        MakeApps(EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE - 1, TEST_FILL_PREFIX);

    std::vector<std::string> newApps = {TEST_NEW_APP_0, TEST_NEW_APP_1};
    ErrCode ret = plugin.OnSetPolicy(newApps, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
    EXPECT_EQ(ret, OVER_MAX_ERR_CODE);
    EXPECT_TRUE(currentData.empty());
}

/**
 * @tc.name: OnSetPolicyBoundaryAtLimitTest
 * @tc.desc: Test OnSetPolicy succeeds exactly at the limit boundary (data.size()+currentData == MAX).
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, OnSetPolicyBoundaryAtLimitTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;

    std::vector<std::string> fillData =
        MakeApps(EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE - 1, TEST_FILL_PREFIX);
    ErrCode ret = plugin.OnSetPolicy(fillData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);

    /* Adding exactly 1 more app reaches the limit boundary — should succeed */
    std::vector<std::string> oneMore = {TEST_NEW_APP_0};
    ret = plugin.OnSetPolicy(oneMore, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(currentData.size(), static_cast<size_t>(EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE));
}

/**
 * @tc.name: OnRemovePolicyDiffTest
 * @tc.desc: Test OnRemovePolicy removes by set difference and is idempotent for absent elements.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, OnRemovePolicyDiffTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> setData = {TEST_APP_A, TEST_APP_B, TEST_APP_C};
    ErrCode ret = plugin.OnSetPolicy(setData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);

    std::vector<std::string> removeData = {TEST_APP_A};
    ret = plugin.OnRemovePolicy(removeData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    EXPECT_EQ(currentData, Sorted({TEST_APP_B, TEST_APP_C}));

    /* Removing an absent element is idempotent */
    std::vector<std::string> removeAbsent = {TEST_APP_ABSENT};
    ret = plugin.OnRemovePolicy(removeAbsent, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    EXPECT_EQ(currentData, Sorted({TEST_APP_B, TEST_APP_C}));

    /* Removing an already-removed element is idempotent */
    std::vector<std::string> removeAgain = {TEST_APP_A};
    ret = plugin.OnRemovePolicy(removeAgain, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    EXPECT_EQ(currentData, Sorted({TEST_APP_B, TEST_APP_C}));
}

/**
 * @tc.name: OnRemovePolicyEmptyRejectTest
 * @tc.desc: Test OnRemovePolicy with empty data returns PARAMETER_VERIFICATION_FAILED(9200012), data unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, OnRemovePolicyEmptyRejectTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    std::vector<std::string> emptyData;
    std::vector<std::string> currentData = {TEST_APP_A, TEST_APP_B};
    std::vector<std::string> mergeData = {TEST_APP_A, TEST_APP_B};
    ErrCode ret = plugin.OnRemovePolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(ret, PARAM_VERIFY_ERR_CODE);
    EXPECT_EQ(currentData, Sorted({TEST_APP_A, TEST_APP_B}));
}

/**
 * @tc.name: OnRemovePolicyOverSizeRejectTest
 * @tc.desc: Test OnRemovePolicy with over-size input returns POLICY_LIST_OVER_SIZE(9200019), data unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, OnRemovePolicyOverSizeRejectTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    std::vector<std::string> currentData = {TEST_APP_A, TEST_APP_B};
    std::vector<std::string> mergeData = {TEST_APP_A, TEST_APP_B};

    std::vector<std::string> overSizeData =
        MakeApps(EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE + 1, TEST_APP_PREFIX);
    ErrCode ret = plugin.OnRemovePolicy(overSizeData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
    EXPECT_EQ(ret, OVER_MAX_ERR_CODE);
    EXPECT_EQ(currentData, Sorted({TEST_APP_A, TEST_APP_B}));
}

/**
 * @tc.name: OnRemovePolicyAllTest
 * @tc.desc: Test OnRemovePolicy removing all elements leaves currentData empty.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, OnRemovePolicyAllTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> setData = {TEST_APP_A, TEST_APP_B};
    ErrCode ret = plugin.OnSetPolicy(setData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);

    std::vector<std::string> removeAll = {TEST_APP_A, TEST_APP_B};
    ret = plugin.OnRemovePolicy(removeAll, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    EXPECT_TRUE(currentData.empty());
}

/**
 * @tc.name: SerializeRoundTripTest
 * @tc.desc: Test ArrayStringSerializer serialize/deserialize round trip preserves data.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, SerializeRoundTripTest, TestSize.Level1)
{
    std::vector<std::string> data = {TEST_APP_A, TEST_APP_B, TEST_APP_C};
    std::string jsonString;
    bool serRet = ArrayStringSerializer::GetInstance()->Serialize(data, jsonString);
    ASSERT_TRUE(serRet);
    std::vector<std::string> result;
    bool deRet = ArrayStringSerializer::GetInstance()->Deserialize(jsonString, result);
    ASSERT_TRUE(deRet);
    EXPECT_EQ(result, data);

    std::vector<std::string> emptyData;
    std::string emptyJson;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->Serialize(emptyData, emptyJson));
    std::vector<std::string> emptyResult;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->Deserialize(emptyJson, emptyResult));
    EXPECT_TRUE(emptyResult.empty());
}

/**
 * @tc.name: WritePolicyGetPolicyRoundTripTest
 * @tc.desc: Test ArrayStringSerializer WritePolicy/GetPolicy MessageParcel round trip with dedup.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, WritePolicyGetPolicyRoundTripTest, TestSize.Level1)
{
    std::vector<std::string> data = {TEST_APP_A, TEST_APP_B, TEST_APP_A}; /* contains duplicate */
    MessageParcel parcel;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->WritePolicy(parcel, data));

    std::vector<std::string> result;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->GetPolicy(parcel, result));
    /* GetPolicy sorts and deduplicates */
    EXPECT_EQ(result, Sorted({TEST_APP_A, TEST_APP_B}));
    EXPECT_EQ(result.size(), static_cast<size_t>(2));
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
