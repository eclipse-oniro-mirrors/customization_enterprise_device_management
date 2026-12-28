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
#include "allowed_install_apps_plugin.h"
#include "disallowed_install_apps_plugin.h"
#undef protected
#undef private

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "ipolicy_manager.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "plugin_singleton.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
const std::string TEST_INSTALL_APP_A = "com.edm.test.installA";
const std::string TEST_INSTALL_APP_B = "com.edm.test.installB";
const std::string TEST_INSTALL_APP_C = "com.edm.test.installC";
const std::string TEST_INSTALL_APP_ABSENT = "com.edm.test.installAbsent";
const std::string TEST_INSTALL_ADMIN = "com.edm.test.virtualAdmin";
const std::string TEST_INSTALL_PREFIX = "com.edm.test.installOver";
const std::string TEST_INSTALL_FILL_PREFIX = "com.edm.test.installFill";
const std::string TEST_INSTALL_NEW_APP_0 = "com.edm.test.installNew0";
const std::string TEST_INSTALL_NEW_APP_1 = "com.edm.test.installNew1";
const int32_t INSTALL_OVER_MAX_ERR_CODE = 9200019;

namespace {
template <typename T>
void InitInstallStorageAttributes(T &plugin)
{
    plugin.maxListSize_ = EdmConstants::APPID_MAX_SIZE;
    plugin.overMaxReturnErrCode_ = EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
}

std::vector<std::string> MakeInstallApps(uint32_t count, const std::string &prefix)
{
    std::vector<std::string> apps;
    for (uint32_t i = 0; i < count; i++) {
        apps.push_back(prefix + std::to_string(i));
    }
    return apps;
}

std::vector<std::string> SortedInstallApps(std::vector<std::string> data)
{
    std::sort(data.begin(), data.end());
    return data;
}

class AllowedAdminRemoveCapturePlugin : public AllowedInstallAppsPlugin {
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

class AllowedInstallAppsPluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);

    static void TearDownTestSuite(void);
};

void AllowedInstallAppsPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void AllowedInstallAppsPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: InitPluginAttributeTest
 * @tc.desc: Test AllowedInstallAppsPlugin::InitPlugin attributes (code/policyName/serializer/listeners/limits).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedInstallAppsPluginTest, InitPluginAttributeTest, TestSize.Level1)
{
    AllowedInstallAppsPlugin plugin;
    auto pluginTemplate = std::make_shared<IPluginTemplate<AllowedInstallAppsPlugin,
        std::vector<std::string>>>();
    plugin.InitPlugin(pluginTemplate);
    EXPECT_EQ(pluginTemplate->GetCode(), EdmInterfaceCode::ALLOWED_INSTALL_APPS);
    EXPECT_EQ(pluginTemplate->GetPolicyName(), PolicyName::POLICY_ALLOWED_INSTALL_APPS);
    EXPECT_TRUE(pluginTemplate->NeedSavePolicy());
    EXPECT_EQ(plugin.maxListSize_, EdmConstants::APPID_MAX_SIZE);
    EXPECT_EQ(plugin.overMaxReturnErrCode_, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
}

/**
 * @tc.name: SetMergeDedupTest
 * @tc.desc: Test OnBasicSetPolicy merges currentData/mergeData with dedup (AC-2.1/AC-2.2).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedInstallAppsPluginTest, SetMergeDedupTest, TestSize.Level1)
{
    AllowedInstallAppsPlugin plugin;
    InitInstallStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> firstSet = {TEST_INSTALL_APP_A, TEST_INSTALL_APP_B};
    ErrCode ret = plugin.OnBasicSetPolicy(firstSet, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData, SortedInstallApps({TEST_INSTALL_APP_A, TEST_INSTALL_APP_B}));
    EXPECT_EQ(mergeData, SortedInstallApps({TEST_INSTALL_APP_A, TEST_INSTALL_APP_B}));

    std::vector<std::string> secondSet = {TEST_INSTALL_APP_B, TEST_INSTALL_APP_C};
    ret = plugin.OnBasicSetPolicy(secondSet, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData.size(), static_cast<size_t>(3));
    EXPECT_EQ(currentData, SortedInstallApps({TEST_INSTALL_APP_A, TEST_INSTALL_APP_B, TEST_INSTALL_APP_C}));
    EXPECT_EQ(mergeData, SortedInstallApps({TEST_INSTALL_APP_A, TEST_INSTALL_APP_B, TEST_INSTALL_APP_C}));
}

/**
 * @tc.name: RemoveDiffTest
 * @tc.desc: Test OnBasicRemovePolicy removes by set difference and is idempotent (AC-2.3, E-6).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedInstallAppsPluginTest, RemoveDiffTest, TestSize.Level1)
{
    AllowedInstallAppsPlugin plugin;
    InitInstallStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> setData = {TEST_INSTALL_APP_A, TEST_INSTALL_APP_B, TEST_INSTALL_APP_C};
    ErrCode ret = plugin.OnBasicSetPolicy(setData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);

    std::vector<std::string> removeData = {TEST_INSTALL_APP_A};
    ret = plugin.OnBasicRemovePolicy(removeData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData, SortedInstallApps({TEST_INSTALL_APP_B, TEST_INSTALL_APP_C}));

    std::vector<std::string> removeAbsent = {TEST_INSTALL_APP_ABSENT};
    ret = plugin.OnBasicRemovePolicy(removeAbsent, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData, SortedInstallApps({TEST_INSTALL_APP_B, TEST_INSTALL_APP_C}));

    ret = plugin.OnBasicRemovePolicy(removeData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(currentData, SortedInstallApps({TEST_INSTALL_APP_B, TEST_INSTALL_APP_C}));
}

/**
 * @tc.name: EmptyArrayNoopTest
 * @tc.desc: Test empty array and empty package name set/remove returns PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(AllowedInstallAppsPluginTest, EmptyArrayNoopTest, TestSize.Level1)
{
    AllowedInstallAppsPlugin plugin;
    InitInstallStorageAttributes(plugin);
    std::vector<std::string> emptyData;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    ErrCode ret = plugin.OnBasicSetPolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());
    ret = plugin.OnBasicRemovePolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());

    std::vector<std::string> setData = {TEST_INSTALL_APP_A};
    ret = plugin.OnBasicSetPolicy(setData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ret = plugin.OnBasicSetPolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(currentData, std::vector<std::string>{TEST_INSTALL_APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{TEST_INSTALL_APP_A});
    ret = plugin.OnBasicRemovePolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(currentData, std::vector<std::string>{TEST_INSTALL_APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{TEST_INSTALL_APP_A});

    std::vector<std::string> emptyItemData = {TEST_INSTALL_APP_A, ""};
    ret = plugin.OnBasicSetPolicy(emptyItemData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ret = plugin.OnBasicRemovePolicy(emptyItemData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(currentData, std::vector<std::string>{TEST_INSTALL_APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{TEST_INSTALL_APP_A});
}

/**
 * @tc.name: OverSizeRejectTest
 * @tc.desc: Test over-size input and over-size merge both return 9200019 with data unchanged (AC-2.x, I-2/I-5).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedInstallAppsPluginTest, OverSizeRejectTest, TestSize.Level1)
{
    AllowedInstallAppsPlugin plugin;
    InitInstallStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;

    std::vector<std::string> overSizeData = MakeInstallApps(EdmConstants::APPID_MAX_SIZE + 1, TEST_INSTALL_PREFIX);
    ErrCode ret = plugin.OnBasicSetPolicy(overSizeData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_TRUE(ret == EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
    EXPECT_EQ(ret, INSTALL_OVER_MAX_ERR_CODE);
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());

    std::vector<std::string> fillData = MakeInstallApps(EdmConstants::APPID_MAX_SIZE - 1, TEST_INSTALL_FILL_PREFIX);
    ret = plugin.OnBasicSetPolicy(fillData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_EQ(currentData.size(), static_cast<size_t>(EdmConstants::APPID_MAX_SIZE - 1));

    std::vector<std::string> newApps = {TEST_INSTALL_NEW_APP_0, TEST_INSTALL_NEW_APP_1};
    ret = plugin.OnBasicSetPolicy(newApps, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_TRUE(ret == EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
    EXPECT_EQ(ret, INSTALL_OVER_MAX_ERR_CODE);
    EXPECT_EQ(currentData.size(), static_cast<size_t>(EdmConstants::APPID_MAX_SIZE - 1));
    EXPECT_EQ(mergeData.size(), static_cast<size_t>(EdmConstants::APPID_MAX_SIZE - 1));
    EXPECT_TRUE(std::find(currentData.begin(), currentData.end(), TEST_INSTALL_NEW_APP_0) == currentData.end());
    EXPECT_TRUE(std::find(currentData.begin(), currentData.end(), TEST_INSTALL_NEW_APP_1) == currentData.end());
}

/**
 * @tc.name: AdminRemoveMergeTest
 * @tc.desc: Test OnBasicAdminRemove difference semantics and mergeData kept intact (AC-4.1 plugin level).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedInstallAppsPluginTest, AdminRemoveMergeTest, TestSize.Level1)
{
    AllowedAdminRemoveCapturePlugin plugin;
    InitInstallStorageAttributes(plugin);
    std::vector<std::string> removedAdminData = {TEST_INSTALL_APP_A, TEST_INSTALL_APP_B};
    std::vector<std::string> mergeData = {TEST_INSTALL_APP_B, TEST_INSTALL_APP_C};
    ErrCode ret = plugin.OnBasicAdminRemove(TEST_INSTALL_ADMIN, removedAdminData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(plugin.capturedRemoveData_, std::vector<std::string>{TEST_INSTALL_APP_A});
    EXPECT_EQ(mergeData, SortedInstallApps({TEST_INSTALL_APP_B, TEST_INSTALL_APP_C}));
}

/**
 * @tc.name: SerializeRoundTripTest
 * @tc.desc: Test ArrayStringSerializer serialize/deserialize round trip keeps data (AC-2.4).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedInstallAppsPluginTest, SerializeRoundTripTest, TestSize.Level1)
{
    std::vector<std::string> data = {TEST_INSTALL_APP_A, TEST_INSTALL_APP_B, TEST_INSTALL_APP_C};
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
 * @tc.name: CrossPolicyIndependenceTest
 * @tc.desc: Test allowed/disallowed plugins keep independent storage and attributes (AC-2.5).
 * @tc.type: FUNC
 */
HWTEST_F(AllowedInstallAppsPluginTest, CrossPolicyIndependenceTest, TestSize.Level1)
{
    AllowedInstallAppsPlugin allowedPlugin;
    InitInstallStorageAttributes(allowedPlugin);
    DisallowedInstallAppsPlugin disallowedPlugin;
    InitInstallStorageAttributes(disallowedPlugin);

    std::vector<std::string> allowedCurrent;
    std::vector<std::string> allowedMerge;
    std::vector<std::string> disallowedCurrent;
    std::vector<std::string> disallowedMerge;
    std::vector<std::string> allowedSet = {TEST_INSTALL_APP_A, TEST_INSTALL_APP_B};
    std::vector<std::string> disallowedSet = {TEST_INSTALL_APP_C};
    ErrCode ret = allowedPlugin.OnBasicSetPolicy(allowedSet, allowedCurrent, allowedMerge, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ret = disallowedPlugin.OnBasicSetPolicy(disallowedSet, disallowedCurrent, disallowedMerge, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    EXPECT_EQ(allowedCurrent, SortedInstallApps({TEST_INSTALL_APP_A, TEST_INSTALL_APP_B}));
    EXPECT_EQ(allowedMerge, SortedInstallApps({TEST_INSTALL_APP_A, TEST_INSTALL_APP_B}));
    EXPECT_EQ(disallowedCurrent, std::vector<std::string>{TEST_INSTALL_APP_C});
    EXPECT_EQ(disallowedMerge, std::vector<std::string>{TEST_INSTALL_APP_C});

    auto allowedTemplate = std::make_shared<IPluginTemplate<AllowedInstallAppsPlugin, std::vector<std::string>>>();
    auto disallowedTemplate =
        std::make_shared<IPluginTemplate<DisallowedInstallAppsPlugin, std::vector<std::string>>>();
    allowedPlugin.InitPlugin(allowedTemplate);
    disallowedPlugin.InitPlugin(disallowedTemplate);
    EXPECT_TRUE(allowedTemplate->GetCode() != disallowedTemplate->GetCode());
    EXPECT_EQ(allowedTemplate->GetPolicyName(), PolicyName::POLICY_ALLOWED_INSTALL_APPS);
    EXPECT_EQ(disallowedTemplate->GetPolicyName(), PolicyName::POLICY_DISALLOWED_INSTALL_APPS);
    EXPECT_TRUE(allowedTemplate->GetPolicyName() != disallowedTemplate->GetPolicyName());
}

namespace {
/* R1/BR-10：互斥检查读取对方策略 combined 值；注入 fake IPolicyManager 模拟设备级状态 */
class FakeInstallMutexPolicyManager : public IPolicyManager {
public:
    std::string disallowedCombined_;
    ErrCode GetPolicy(const std::string &adminName, const std::string &policyName, std::string &policyValue,
        int32_t userId) override
    {
        if (policyName == PolicyName::POLICY_DISALLOWED_INSTALL_APPS) {
            policyValue = disallowedCombined_;
        }
        return ERR_OK;
    }
};

class ScopedFakeInstallPolicyManager {
public:
    explicit ScopedFakeInstallPolicyManager(IPolicyManager *fake) : saved_(IPolicyManager::policyManagerInstance_)
    {
        IPolicyManager::policyManagerInstance_ = fake;
    }
    ~ScopedFakeInstallPolicyManager()
    {
        IPolicyManager::policyManagerInstance_ = saved_;
    }
private:
    IPolicyManager *saved_;
};
} // namespace

/**
 * @tc.name: MutexSetRejected9200010Test
 * @tc.desc: AC-5.2(R1)：黑名单 combined 非空时设置白名单被拒 9200010，数据不变更（与黑名单侧对称）。
 * @tc.type: FUNC
 */
HWTEST_F(AllowedInstallAppsPluginTest, MutexSetRejected9200010Test, TestSize.Level1)
{
    AllowedInstallAppsPlugin plugin;
    InitInstallStorageAttributes(plugin);
    FakeInstallMutexPolicyManager fake;
    fake.disallowedCombined_ = "[\"com.edm.other.app\"]";
    ScopedFakeInstallPolicyManager scoped(&fake);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> setData = {TEST_INSTALL_APP_A};
    ErrCode ret = plugin.OnBasicSetPolicy(setData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, static_cast<ErrCode>(EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED));
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());
}

/**
 * @tc.name: MutexEmptyArrayBypassTest
 * @tc.desc: AC-5.5(R1)：空数组优先返回参数校验失败，不触发互斥检查 9200010。
 * @tc.type: FUNC
 */
HWTEST_F(AllowedInstallAppsPluginTest, MutexEmptyArrayBypassTest, TestSize.Level1)
{
    AllowedInstallAppsPlugin plugin;
    InitInstallStorageAttributes(plugin);
    FakeInstallMutexPolicyManager fake;
    fake.disallowedCombined_ = "[\"com.edm.other.app\"]";
    ScopedFakeInstallPolicyManager scoped(&fake);
    std::vector<std::string> emptyData;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    ErrCode ret = plugin.OnBasicSetPolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_TRUE(currentData.empty());
}

/**
 * @tc.name: MutexRemoveNotRestrictedTest
 * @tc.desc: AC-5.6(R1)：白名单 remove 不受互斥限制。
 * @tc.type: FUNC
 */
HWTEST_F(AllowedInstallAppsPluginTest, MutexRemoveNotRestrictedTest, TestSize.Level1)
{
    AllowedInstallAppsPlugin plugin;
    InitInstallStorageAttributes(plugin);
    FakeInstallMutexPolicyManager fake;
    ScopedFakeInstallPolicyManager scoped(&fake);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> setData = {TEST_INSTALL_APP_A, TEST_INSTALL_APP_B};
    ASSERT_EQ(plugin.OnBasicSetPolicy(setData, currentData, mergeData, DEFAULT_USER_ID), ERR_OK);
    fake.disallowedCombined_ = "[\"com.edm.other.app\"]";
    std::vector<std::string> removeData = {TEST_INSTALL_APP_A};
    ErrCode ret = plugin.OnBasicRemovePolicy(removeData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(currentData, SortedInstallApps({TEST_INSTALL_APP_B}));
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
