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
const std::string TEST_APP_A = "com.edm.test.appA";
const std::string TEST_APP_B = "com.edm.test.appB";
const std::string TEST_APP_C = "com.edm.test.appC";
const std::string TEST_APP_ABSENT = "com.edm.test.absent";
const std::string TEST_VIRTUAL_ADMIN = "com.edm.test.virtual";
const std::string TEST_APP_PREFIX = "com.edm.test.over";
const std::string TEST_FILL_PREFIX = "com.edm.test.fill";
const std::string TEST_NEW_APP_0 = "com.edm.test.new0";
const std::string TEST_NEW_APP_1 = "com.edm.test.new1";
const int32_t OVER_MAX_ERR_CODE = 9200019;

namespace {
template <typename T>
void InitStorageAttributes(T &plugin)
{
    plugin.maxListSize_ = EdmConstants::APPID_MAX_SIZE;
    plugin.overMaxReturnErrCode_ = EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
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

class DisallowedAdminRemoveCapturePlugin : public DisallowedInstallAppsPlugin {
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

class DisallowedInstallAppsPluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);

    static void TearDownTestSuite(void);
};

void DisallowedInstallAppsPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void DisallowedInstallAppsPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: InitPluginAttributeTest
 * @tc.desc: Test DisallowedInstallAppsPlugin::InitPlugin attributes (code/policyName/serializer/listeners/limits).
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedInstallAppsPluginTest, InitPluginAttributeTest, TestSize.Level1)
{
    DisallowedInstallAppsPlugin plugin;
    auto pluginTemplate = std::make_shared<IPluginTemplate<DisallowedInstallAppsPlugin,
        std::vector<std::string>>>();
    plugin.InitPlugin(pluginTemplate);
    EXPECT_EQ(pluginTemplate->GetCode(), EdmInterfaceCode::DISALLOWED_INSTALL_APPS);
    EXPECT_EQ(pluginTemplate->GetPolicyName(), PolicyName::POLICY_DISALLOWED_INSTALL_APPS);
    EXPECT_TRUE(pluginTemplate->NeedSavePolicy());
    EXPECT_EQ(plugin.maxListSize_, EdmConstants::APPID_MAX_SIZE);
    EXPECT_EQ(plugin.overMaxReturnErrCode_, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
}

/**
 * @tc.name: SetMergeDedupTest
 * @tc.desc: Test OnBasicSetPolicy merges currentData/mergeData with dedup (AC-1.1/AC-1.2).
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedInstallAppsPluginTest, SetMergeDedupTest, TestSize.Level1)
{
    DisallowedInstallAppsPlugin plugin;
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
HWTEST_F(DisallowedInstallAppsPluginTest, RemoveDiffTest, TestSize.Level1)
{
    DisallowedInstallAppsPlugin plugin;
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
 * @tc.desc: Test empty array and empty package name set/remove return PARAMETER_VERIFICATION_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedInstallAppsPluginTest, EmptyArrayNoopTest, TestSize.Level1)
{
    DisallowedInstallAppsPlugin plugin;
    InitStorageAttributes(plugin);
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

    std::vector<std::string> setData = {TEST_APP_A};
    ret = plugin.OnBasicSetPolicy(setData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ret = plugin.OnBasicSetPolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(currentData, std::vector<std::string>{TEST_APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{TEST_APP_A});
    ret = plugin.OnBasicRemovePolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(currentData, std::vector<std::string>{TEST_APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{TEST_APP_A});

    std::vector<std::string> emptyItemData = {TEST_APP_A, ""};
    ret = plugin.OnBasicSetPolicy(emptyItemData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    ret = plugin.OnBasicRemovePolicy(emptyItemData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_EQ(currentData, std::vector<std::string>{TEST_APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{TEST_APP_A});
}

/**
 * @tc.name: OverSizeRejectTest
 * @tc.desc: Test over-size input and over-size merge both return 9200019 with data unchanged (AC-1.6, I-2/I-5).
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedInstallAppsPluginTest, OverSizeRejectTest, TestSize.Level1)
{
    DisallowedInstallAppsPlugin plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;

    std::vector<std::string> overSizeData = MakeApps(EdmConstants::APPID_MAX_SIZE + 1, TEST_APP_PREFIX);
    ErrCode ret = plugin.OnBasicSetPolicy(overSizeData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_TRUE(ret == EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
    EXPECT_EQ(ret, OVER_MAX_ERR_CODE);
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());

    std::vector<std::string> fillData = MakeApps(EdmConstants::APPID_MAX_SIZE - 1, TEST_FILL_PREFIX);
    ret = plugin.OnBasicSetPolicy(fillData, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_TRUE(ret == ERR_OK);
    ASSERT_EQ(currentData.size(), static_cast<size_t>(EdmConstants::APPID_MAX_SIZE - 1));

    std::vector<std::string> newApps = {TEST_NEW_APP_0, TEST_NEW_APP_1};
    ret = plugin.OnBasicSetPolicy(newApps, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_TRUE(ret == EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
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
HWTEST_F(DisallowedInstallAppsPluginTest, AdminRemoveMergeTest, TestSize.Level1)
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
HWTEST_F(DisallowedInstallAppsPluginTest, SerializeRoundTripTest, TestSize.Level1)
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

namespace {
/* R1/BR-10：互斥检查读取对方策略 combined 值；注入 fake IPolicyManager 模拟设备级状态 */
class FakeMutexPolicyManager : public IPolicyManager {
public:
    std::string allowedCombined_;
    ErrCode GetPolicy(const std::string &adminName, const std::string &policyName, std::string &policyValue,
        int32_t userId) override
    {
        if (policyName == PolicyName::POLICY_ALLOWED_INSTALL_APPS) {
            policyValue = allowedCombined_;
        }
        return ERR_OK;
    }
};

class ScopedFakePolicyManager {
public:
    explicit ScopedFakePolicyManager(IPolicyManager *fake) : saved_(IPolicyManager::policyManagerInstance_)
    {
        IPolicyManager::policyManagerInstance_ = fake;
    }
    ~ScopedFakePolicyManager()
    {
        IPolicyManager::policyManagerInstance_ = saved_;
    }
private:
    IPolicyManager *saved_;
};
} // namespace

/**
 * @tc.name: MutexSetRejected9200010Test
 * @tc.desc: AC-5.1(R1)：白名单 combined 非空时设置黑名单被拒 9200010(CONFIGURATION_CONFLICT_FAILED)，数据不变更（原子拒绝）。
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedInstallAppsPluginTest, MutexSetRejected9200010Test, TestSize.Level1)
{
    DisallowedInstallAppsPlugin plugin;
    InitStorageAttributes(plugin);
    FakeMutexPolicyManager fake;
    fake.allowedCombined_ = "[\"com.edm.other.app\"]";
    ScopedFakePolicyManager scoped(&fake);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> setData = {TEST_APP_A};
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
HWTEST_F(DisallowedInstallAppsPluginTest, MutexEmptyArrayBypassTest, TestSize.Level1)
{
    DisallowedInstallAppsPlugin plugin;
    InitStorageAttributes(plugin);
    FakeMutexPolicyManager fake;
    fake.allowedCombined_ = "[\"com.edm.other.app\"]";
    ScopedFakePolicyManager scoped(&fake);
    std::vector<std::string> emptyData;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    ErrCode ret = plugin.OnBasicSetPolicy(emptyData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_TRUE(currentData.empty());
}

/**
 * @tc.name: MutexPassWhenOtherListEmptyTest
 * @tc.desc: AC-5.4(R1) 插件侧前提：对方名单 combined 为空时设置成功。
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedInstallAppsPluginTest, MutexPassWhenOtherListEmptyTest, TestSize.Level1)
{
    DisallowedInstallAppsPlugin plugin;
    InitStorageAttributes(plugin);
    FakeMutexPolicyManager fake;
    fake.allowedCombined_ = "";
    ScopedFakePolicyManager scoped(&fake);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> setData = {TEST_APP_A};
    ErrCode ret = plugin.OnBasicSetPolicy(setData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(currentData, Sorted({TEST_APP_A}));
}

/**
 * @tc.name: MutexRemoveNotRestrictedTest
 * @tc.desc: AC-5.6(R1)：remove 不受互斥限制（对方名单非空时差集删减仍成功）。
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedInstallAppsPluginTest, MutexRemoveNotRestrictedTest, TestSize.Level1)
{
    DisallowedInstallAppsPlugin plugin;
    InitStorageAttributes(plugin);
    FakeMutexPolicyManager fake;
    ScopedFakePolicyManager scoped(&fake);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> setData = {TEST_APP_A, TEST_APP_B};
    ASSERT_EQ(plugin.OnBasicSetPolicy(setData, currentData, mergeData, DEFAULT_USER_ID), ERR_OK);
    /* 对方名单变为非空后，remove 仍应成功 */
    fake.allowedCombined_ = "[\"com.edm.other.app\"]";
    std::vector<std::string> removeData = {TEST_APP_A};
    ErrCode ret = plugin.OnBasicRemovePolicy(removeData, currentData, mergeData, DEFAULT_USER_ID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(currentData, Sorted({TEST_APP_B}));
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
