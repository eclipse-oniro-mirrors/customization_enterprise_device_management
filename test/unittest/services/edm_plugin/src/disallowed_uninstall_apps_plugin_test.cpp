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
const std::string TEST_APP_A = "com.edm.test.appA";
const std::string TEST_APP_B = "com.edm.test.appB";
const std::string TEST_APP_C = "com.edm.test.appC";
const std::string TEST_APP_ABSENT = "com.edm.test.absent";
const std::string TEST_VIRTUAL_ADMIN = "com.edm.test.virtual";
const std::string TEST_APP_PREFIX = "com.edm.test.over";
const std::string TEST_FILL_PREFIX = "com.edm.test.fill";
const std::string TEST_NEW_APP_0 = "com.edm.test.new0";
const std::string TEST_NEW_APP_1 = "com.edm.test.new1";
const int32_t OVER_MAX_ERR_CODE = 9200012;

namespace {
template <typename T>
void InitStorageAttributes(T &plugin)
{
    plugin.maxListSize_ = EdmConstants::APPID_MAX_SIZE;
    plugin.overMaxReturnErrCode_ = EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
}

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

class DisallowedAdminRemoveCapturePlugin : public DisallowedUninstallAppsPlugin {
public:
    std::vector<std::string> capturedRemoveData_;
    ErrCode RemoveOtherModulePolicy(const std::vector<std::string> &data, int32_t userId,
        std::vector<std::string> &failedData) override
    {
        capturedRemoveData_ = data;
        return ERR_OK;
    }
};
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
 * @tc.desc: Test DisallowedUninstallAppsPlugin::InitPlugin attributes (code/policyName/serializer/listeners/limits).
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
    EXPECT_EQ(plugin.maxListSize_, EdmConstants::APPID_MAX_SIZE);
    EXPECT_EQ(plugin.overMaxReturnErrCode_, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: SetMergeDedupTest
 * @tc.desc: Test OnBasicSetPolicy merges currentData/mergeData with dedup (AC-1.1/AC-1.2).
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, SetMergeDedupTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> firstSet = {TEST_APP_A, TEST_APP_B};
    ErrCode ret = plugin.OnBasicSetPolicy(firstSet, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData, Sorted({TEST_APP_A, TEST_APP_B}));
    EXPECT_EQ(mergeData, Sorted({TEST_APP_A, TEST_APP_B}));

    std::vector<std::string> secondSet = {TEST_APP_B, TEST_APP_C};
    ret = plugin.OnBasicSetPolicy(secondSet, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData.size(), static_cast<size_t>(3));
    EXPECT_EQ(currentData, Sorted({TEST_APP_A, TEST_APP_B, TEST_APP_C}));
    EXPECT_EQ(mergeData, Sorted({TEST_APP_A, TEST_APP_B, TEST_APP_C}));
}

/**
 * @tc.name: RemoveDiffTest
 * @tc.desc: Test OnBasicRemovePolicy removes by set difference and is idempotent (AC-1.3, E-6).
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, RemoveDiffTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> setData = {TEST_APP_A, TEST_APP_B, TEST_APP_C};
    ErrCode ret = plugin.OnBasicSetPolicy(setData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);

    std::vector<std::string> removeData = {TEST_APP_A};
    ret = plugin.OnBasicRemovePolicy(removeData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData, Sorted({TEST_APP_B, TEST_APP_C}));

    std::vector<std::string> removeAbsent = {TEST_APP_ABSENT};
    ret = plugin.OnBasicRemovePolicy(removeAbsent, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData, Sorted({TEST_APP_B, TEST_APP_C}));

    ret = plugin.OnBasicRemovePolicy(removeData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData, Sorted({TEST_APP_B, TEST_APP_C}));
}

/**
 * @tc.name: EmptyArrayNoopTest
 * @tc.desc: Test empty array set/remove returns ERR_OK and keeps data unchanged (AC-1.5).
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, EmptyArrayNoopTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> emptyData;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    ErrCode ret = plugin.OnBasicSetPolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());
    ret = plugin.OnBasicRemovePolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());

    std::vector<std::string> setData = {TEST_APP_A};
    ret = plugin.OnBasicSetPolicy(setData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ret = plugin.OnBasicSetPolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData, std::vector<std::string>{TEST_APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{TEST_APP_A});
    ret = plugin.OnBasicRemovePolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData, std::vector<std::string>{TEST_APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{TEST_APP_A});
}

/**
 * @tc.name: OverSizeRejectTest
 * @tc.desc: Test over-size input and over-size merge both return 9200012 with data unchanged (AC-1.6, I-2/I-5).
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, OverSizeRejectTest, TestSize.Level1)
{
    DisallowedUninstallAppsPlugin plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;

    std::vector<std::string> overSizeData = MakeApps(EdmConstants::APPID_MAX_SIZE + 1, TEST_APP_PREFIX);
    ErrCode ret = plugin.OnBasicSetPolicy(overSizeData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(ret, OVER_MAX_ERR_CODE);
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());

    std::vector<std::string> fillData = MakeApps(EdmConstants::APPID_MAX_SIZE - 1, TEST_FILL_PREFIX);
    ret = plugin.OnBasicSetPolicy(fillData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_EQ(currentData.size(), static_cast<size_t>(EdmConstants::APPID_MAX_SIZE - 1));

    std::vector<std::string> newApps = {TEST_NEW_APP_0, TEST_NEW_APP_1};
    ret = plugin.OnBasicSetPolicy(newApps, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(ret, OVER_MAX_ERR_CODE);
    EXPECT_EQ(currentData.size(), static_cast<size_t>(EdmConstants::APPID_MAX_SIZE - 1));
    EXPECT_EQ(mergeData.size(), static_cast<size_t>(EdmConstants::APPID_MAX_SIZE - 1));
    EXPECT_TRUE(std::find(currentData.begin(), currentData.end(), TEST_NEW_APP_0) == currentData.end());
    EXPECT_TRUE(std::find(currentData.begin(), currentData.end(), TEST_NEW_APP_1) == currentData.end());
}

/**
 * @tc.name: AdminRemoveMergeTest
 * @tc.desc: Test OnBasicAdminRemove difference semantics and mergeData kept intact (AC-4.1 plugin level).
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedUninstallAppsPluginTest, AdminRemoveMergeTest, TestSize.Level1)
{
    DisallowedAdminRemoveCapturePlugin plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> removedAdminData = {TEST_APP_A, TEST_APP_B};
    std::vector<std::string> mergeData = {TEST_APP_B, TEST_APP_C};
    ErrCode ret = plugin.OnBasicAdminRemove(TEST_VIRTUAL_ADMIN, removedAdminData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(plugin.capturedRemoveData_, std::vector<std::string>{TEST_APP_A});
    EXPECT_EQ(mergeData, Sorted({TEST_APP_B, TEST_APP_C}));
}

/**
 * @tc.name: SerializeRoundTripTest
 * @tc.desc: Test ArrayStringSerializer serialize/deserialize round trip keeps data (AC-1.4).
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
} // namespace TEST
} // namespace EDM
} // namespace OHOS
