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
#include "disallowed_running_apps_plugin.h"
#undef protected
#undef private

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
namespace {
const std::string APP_A = "com.edm.test.running.a";
const std::string APP_B = "com.edm.test.running.b";
const std::string APP_C = "com.edm.test.running.c";
const std::string APP_ABSENT = "com.edm.test.running.absent";
const std::string ADMIN_A = "com.edm.test.running.admin.a";
const std::string OVER_PREFIX = "com.edm.test.running.over";
const std::string FILL_PREFIX = "com.edm.test.running.fill";

std::vector<std::string> Sorted(std::vector<std::string> data)
{
    std::sort(data.begin(), data.end());
    return data;
}

std::vector<std::string> MakeApps(uint32_t count, const std::string &prefix)
{
    std::vector<std::string> apps;
    for (uint32_t i = 0; i < count; ++i) {
        apps.push_back(prefix + std::to_string(i));
    }
    return apps;
}

void InitStorageAttributes(DisallowedRunningAppsPlugin &plugin)
{
    plugin.maxListSize_ = EdmConstants::APPID_MAX_SIZE;
    plugin.overMaxReturnErrCode_ = EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
}

class RunningAppsHookRecorder : public DisallowedRunningAppsPlugin {
public:
    ErrCode SetOtherModulePolicy(const std::vector<std::string> &data, int32_t userId,
        std::vector<std::string> &failedData) override
    {
        ++setCallCount_;
        lastSetData_ = data;
        lastSetUserId_ = userId;
        externalData_ = data;
        failedData = failedSetData_;
        return setRet_;
    }

    ErrCode RemoveOtherModulePolicy(const std::vector<std::string> &data, int32_t userId,
        std::vector<std::string> &failedData) override
    {
        ++removeCallCount_;
        lastRemoveData_ = data;
        lastRemoveUserId_ = userId;
        externalData_ = data;
        failedData = failedRemoveData_;
        return removeRet_;
    }

    std::vector<std::string> lastSetData_;
    std::vector<std::string> lastRemoveData_;
    std::vector<std::string> externalData_;
    std::vector<std::string> failedSetData_;
    std::vector<std::string> failedRemoveData_;
    int32_t lastSetUserId_ = -1;
    int32_t lastRemoveUserId_ = -1;
    uint32_t setCallCount_ = 0;
    uint32_t removeCallCount_ = 0;
    ErrCode setRet_ = ERR_OK;
    ErrCode removeRet_ = ERR_OK;
};
} // namespace

class DisallowedRunningAppsPluginTest : public testing::Test {};

/**
 * @tc.name: InitPluginAttributeTest
 * @tc.desc: Verify policy code, name, persistence, permission and list limit.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, InitPluginAttributeTest, TestSize.Level1)
{
    auto plugin = std::make_shared<DisallowedRunningAppsPlugin>();
    auto pluginTemplate = std::make_shared<IPluginTemplate<DisallowedRunningAppsPlugin,
        std::vector<std::string>>>();
    pluginTemplate->SetInstance(plugin);
    plugin->InitPlugin(pluginTemplate);
    EXPECT_EQ(pluginTemplate->GetCode(), EdmInterfaceCode::DISALLOWED_RUNNING_APPS);
    EXPECT_EQ(EdmConstants::PolicyCode::DISALLOWED_RUNNING_APPS, 45U);
    EXPECT_EQ(pluginTemplate->GetPolicyName(), PolicyName::POLICY_DISALLOWED_RUNNING_APPS);
    EXPECT_TRUE(pluginTemplate->NeedSavePolicy());
    EXPECT_EQ(pluginTemplate->GetPermission(FuncOperateType::SET, IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmConstants::PERMISSION_TAG_VERSION_12), EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL);
    EXPECT_EQ(plugin->maxListSize_, EdmConstants::APPID_MAX_SIZE);
    EXPECT_EQ(plugin->overMaxReturnErrCode_, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
}

/**
 * @tc.name: SetDeduplicateTest
 * @tc.desc: AC-1.1/EB-6: adding duplicate input stores a sorted unique list.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetDeduplicateTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> rawInput = {APP_B, APP_A, APP_A};
    MessageParcel parcel;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->WritePolicy(parcel, rawInput));
    parcel.RewindRead(0);
    std::vector<std::string> input;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->GetPolicy(parcel, input));
    ASSERT_EQ(input, Sorted({APP_A, APP_B}));
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100), ERR_OK);
    EXPECT_EQ(currentData, Sorted({APP_A, APP_B}));
    EXPECT_EQ(mergeData, Sorted({APP_A, APP_B}));
    EXPECT_EQ(plugin.lastSetData_, Sorted({APP_A, APP_B}));
    EXPECT_EQ(plugin.setCallCount_, 1U);
    EXPECT_EQ(plugin.lastSetUserId_, 100);
}

/**
 * @tc.name: SetMultiAdminUnionTest
 * @tc.desc: AC-1.2: only the new global delta is delivered and ALL is the union.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetMultiAdminUnionTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData = {APP_A};
    std::vector<std::string> otherAdmins = {APP_A};
    std::vector<std::string> input = {APP_A, APP_B};
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, otherAdmins, 100), ERR_OK);
    EXPECT_EQ(plugin.lastSetData_, std::vector<std::string>{APP_B});
    EXPECT_EQ(plugin.setCallCount_, 1U);
    EXPECT_EQ(plugin.lastSetUserId_, 100);
    EXPECT_EQ(currentData, Sorted({APP_A, APP_B}));
    EXPECT_EQ(otherAdmins, Sorted({APP_A, APP_B}));
}

/**
 * @tc.name: SetInputOverLimitTest
 * @tc.desc: AC-1.3: more than 200 input entries returns 9200019 without changing output.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetInputOverLimitTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData = {APP_A};
    std::vector<std::string> mergeData = {APP_A};
    std::vector<std::string> input = MakeApps(EdmConstants::APPID_MAX_SIZE + 1, OVER_PREFIX);
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100),
        EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.setCallCount_, 0U);
}

/**
 * @tc.name: SetDuplicateInputAfterParserTest
 * @tc.desc: AC-1.3/EB-6: 201 copies of one package are deduplicated by the IPC parser before the limit check.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetDuplicateInputAfterParserTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> rawInput(EdmConstants::APPID_MAX_SIZE + 1, APP_A);
    MessageParcel parcel;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->WritePolicy(parcel, rawInput));
    parcel.RewindRead(0);
    std::vector<std::string> input;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->GetPolicy(parcel, input));
    ASSERT_EQ(input, std::vector<std::string>{APP_A});
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100), ERR_OK);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.setCallCount_, 1U);
    EXPECT_EQ(plugin.lastSetData_, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.lastSetUserId_, 100);
}

/**
 * @tc.name: SetMergedOverLimitTest
 * @tc.desc: AC-1.3: a merged result above 200 is rejected without changing output.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetMergedOverLimitTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData = Sorted(MakeApps(EdmConstants::APPID_MAX_SIZE - 1, FILL_PREFIX));
    std::vector<std::string> originalMerge = mergeData;
    std::vector<std::string> input = {APP_A, APP_B};
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100),
        EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
    EXPECT_TRUE(currentData.empty());
    EXPECT_EQ(mergeData, originalMerge);
    EXPECT_EQ(plugin.setCallCount_, 0U);
}

/**
 * @tc.name: SetEmptyNoopTest
 * @tc.desc: AC-1.4: an empty add succeeds without changing the list or calling the hook.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetEmptyNoopTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData = {APP_A};
    std::vector<std::string> mergeData = {APP_A};
    std::vector<std::string> input;
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100), ERR_OK);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{APP_A});
    EXPECT_TRUE(plugin.lastSetData_.empty());
    EXPECT_EQ(plugin.setCallCount_, 0U);
}

/**
 * @tc.name: SetBusinessParameterFailureTest
 * @tc.desc: AC-1.7: a 9200012 execution failure does not update the list.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetBusinessParameterFailureTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    plugin.setRet_ = EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> input = {APP_A};
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100),
        EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());
    EXPECT_EQ(plugin.setCallCount_, 1U);
    EXPECT_EQ(plugin.lastSetData_, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.lastSetUserId_, 100);
}

/**
 * @tc.name: SetExecuteFailureAtomicTest
 * @tc.desc: AC-2.6/AD-03: an add-side 9200016 failure does not save the new list.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetExecuteFailureAtomicTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    plugin.setRet_ = EdmReturnErrCode::EXECUTE_TIME_OUT;
    std::vector<std::string> currentData = {APP_B};
    std::vector<std::string> mergeData = {APP_B};
    std::vector<std::string> input = {APP_A};
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100),
        EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_EQ(plugin.externalData_, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.setCallCount_, 1U);
    EXPECT_EQ(plugin.lastSetUserId_, 100);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_B});
    EXPECT_EQ(mergeData, std::vector<std::string>{APP_B});
}

/**
 * @tc.name: RemoveSingleEntryTest
 * @tc.desc: AC-2.1: removing the only owner's entry removes it from current and merged lists.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, RemoveSingleEntryTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData = {APP_A, APP_B};
    std::vector<std::string> otherAdmins;
    std::vector<std::string> input = {APP_A};
    EXPECT_EQ(plugin.OnBasicRemovePolicy(input, currentData, otherAdmins, 100), ERR_OK);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_B});
    EXPECT_EQ(otherAdmins, std::vector<std::string>{APP_B});
    EXPECT_EQ(plugin.lastRemoveData_, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.removeCallCount_, 1U);
    EXPECT_EQ(plugin.lastRemoveUserId_, 100);
}

/**
 * @tc.name: RemoveKeptByOtherAdminTest
 * @tc.desc: AC-2.2: removing A's entry does not unblock an app still owned by B.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, RemoveKeptByOtherAdminTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData = {APP_A};
    std::vector<std::string> otherAdmins = {APP_A};
    std::vector<std::string> input = {APP_A};
    EXPECT_EQ(plugin.OnBasicRemovePolicy(input, currentData, otherAdmins, 100), ERR_OK);
    EXPECT_TRUE(currentData.empty());
    EXPECT_EQ(otherAdmins, std::vector<std::string>{APP_A});
    EXPECT_TRUE(plugin.lastRemoveData_.empty());
    EXPECT_EQ(plugin.removeCallCount_, 0U);
}

/**
 * @tc.name: RemoveAbsentAndEmptyTest
 * @tc.desc: AC-2.3: absent and empty remove inputs succeed without changing the list.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, RemoveAbsentAndEmptyTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData = {APP_A};
    std::vector<std::string> mergeData = {APP_A};
    std::vector<std::string> absent = {APP_ABSENT};
    EXPECT_EQ(plugin.OnBasicRemovePolicy(absent, currentData, mergeData, 100), ERR_OK);
    std::vector<std::string> empty;
    EXPECT_EQ(plugin.OnBasicRemovePolicy(empty, currentData, mergeData, 100), ERR_OK);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{APP_A});
    EXPECT_TRUE(plugin.lastRemoveData_.empty());
    EXPECT_EQ(plugin.removeCallCount_, 0U);
}

/**
 * @tc.name: RemoveInputOverLimitTest
 * @tc.desc: AC-2.8: more than 200 remove entries returns 9200019 without changing output.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, RemoveInputOverLimitTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData = {APP_A};
    std::vector<std::string> mergeData = {APP_A};
    std::vector<std::string> input = MakeApps(EdmConstants::APPID_MAX_SIZE + 1, OVER_PREFIX);
    EXPECT_EQ(plugin.OnBasicRemovePolicy(input, currentData, mergeData, 100),
        EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.removeCallCount_, 0U);
}

/**
 * @tc.name: RemoveFailureAtomicTest
 * @tc.desc: AC-2.6/AD-03: simulated external changes plus 9200016 do not update EDM output.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, RemoveFailureAtomicTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    plugin.removeRet_ = EdmReturnErrCode::EXECUTE_TIME_OUT;
    std::vector<std::string> currentData = {APP_A};
    std::vector<std::string> mergeData;
    std::vector<std::string> input = {APP_A};
    EXPECT_EQ(plugin.OnBasicRemovePolicy(input, currentData, mergeData, 100),
        EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_EQ(plugin.externalData_, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.removeCallCount_, 1U);
    EXPECT_EQ(plugin.lastRemoveUserId_, 100);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_A});
    EXPECT_TRUE(mergeData.empty());
}

/**
 * @tc.name: AdminRemoveDifferenceTest
 * @tc.desc: AC-2.4: admin removal only delivers entries absent from all remaining admins.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, AdminRemoveDifferenceTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> removedData = {APP_A, APP_B};
    std::vector<std::string> remainingData = {APP_B, APP_C};
    EXPECT_EQ(plugin.OnBasicAdminRemove(ADMIN_A, removedData, remainingData, 100), ERR_OK);
    EXPECT_EQ(plugin.lastRemoveData_, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.removeCallCount_, 1U);
    EXPECT_EQ(plugin.lastRemoveUserId_, 100);
    EXPECT_EQ(remainingData, Sorted({APP_B, APP_C}));
}

/**
 * @tc.name: SetNoGlobalDeltaTest
 * @tc.desc: An app already owned by another admin updates only the current admin and is not delivered again.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetNoGlobalDeltaTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData = {APP_A};
    std::vector<std::string> input = {APP_A};
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100), ERR_OK);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.setCallCount_, 0U);
}

/**
 * @tc.name: SetPartialFailureTest
 * @tc.desc: Successfully delivered additions are saved while failed additions are excluded.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetPartialFailureTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    plugin.failedSetData_ = {APP_A};
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> input = {APP_A, APP_B};
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100), ERR_OK);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_B});
    EXPECT_EQ(mergeData, std::vector<std::string>{APP_B});
    EXPECT_EQ(plugin.setCallCount_, 1U);
    EXPECT_EQ(plugin.lastSetData_, Sorted({APP_A, APP_B}));
    EXPECT_EQ(plugin.lastSetUserId_, 100);
}

/**
 * @tc.name: RemovePartialFailureTest
 * @tc.desc: Failed removals remain in the current and merged lists without other admins.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, RemovePartialFailureTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    plugin.failedRemoveData_ = {APP_A};
    std::vector<std::string> currentData = {APP_A, APP_B};
    std::vector<std::string> mergeData;
    std::vector<std::string> input = {APP_A, APP_B};
    EXPECT_EQ(plugin.OnBasicRemovePolicy(input, currentData, mergeData, 100), ERR_OK);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.removeCallCount_, 1U);
    EXPECT_EQ(plugin.lastRemoveData_, Sorted({APP_A, APP_B}));
    EXPECT_EQ(plugin.lastRemoveUserId_, 100);
}

/**
 * @tc.name: AdminRemoveFailureTest
 * @tc.desc: Admin removal propagates the downstream error, payload and account ID.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, AdminRemoveFailureTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    plugin.removeRet_ = EdmReturnErrCode::EXECUTE_TIME_OUT;
    std::vector<std::string> removedData = {APP_A};
    std::vector<std::string> remainingData;
    EXPECT_EQ(plugin.OnBasicAdminRemove(ADMIN_A, removedData, remainingData, 100),
        EdmReturnErrCode::EXECUTE_TIME_OUT);
    EXPECT_EQ(plugin.removeCallCount_, 1U);
    EXPECT_EQ(plugin.lastRemoveData_, std::vector<std::string>{APP_A});
    EXPECT_EQ(plugin.lastRemoveUserId_, 100);
}

/**
 * @tc.name: SetInputExactLimitTest
 * @tc.desc: Exactly 200 input entries are accepted and delivered once.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetInputExactLimitTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> input = MakeApps(EdmConstants::APPID_MAX_SIZE, FILL_PREFIX);
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100), ERR_OK);
    EXPECT_EQ(currentData.size(), EdmConstants::APPID_MAX_SIZE);
    EXPECT_EQ(mergeData.size(), EdmConstants::APPID_MAX_SIZE);
    EXPECT_EQ(plugin.setCallCount_, 1U);
    EXPECT_EQ(plugin.lastSetData_, input);
    EXPECT_EQ(plugin.lastSetUserId_, 100);
}

/**
 * @tc.name: SetMergedExactLimitTest
 * @tc.desc: A merged list containing exactly 200 entries is accepted.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, SetMergedExactLimitTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData = MakeApps(EdmConstants::APPID_MAX_SIZE - 1, FILL_PREFIX);
    std::vector<std::string> input = {APP_A};
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100), ERR_OK);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_A});
    EXPECT_EQ(mergeData.size(), EdmConstants::APPID_MAX_SIZE);
    EXPECT_EQ(plugin.setCallCount_, 1U);
    EXPECT_EQ(plugin.lastSetData_, std::vector<std::string>{APP_A});
}

/**
 * @tc.name: RemoveInputExactLimitTest
 * @tc.desc: Exactly 200 remove entries are accepted and delivered once.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, RemoveInputExactLimitTest, TestSize.Level1)
{
    RunningAppsHookRecorder plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> input = MakeApps(EdmConstants::APPID_MAX_SIZE, FILL_PREFIX);
    std::vector<std::string> currentData = input;
    std::vector<std::string> mergeData;
    EXPECT_EQ(plugin.OnBasicRemovePolicy(input, currentData, mergeData, 100), ERR_OK);
    EXPECT_TRUE(currentData.empty());
    EXPECT_TRUE(mergeData.empty());
    EXPECT_EQ(plugin.removeCallCount_, 1U);
    EXPECT_EQ(plugin.lastRemoveData_.size(), EdmConstants::APPID_MAX_SIZE);
    EXPECT_EQ(plugin.lastRemoveUserId_, 100);
}

/**
 * @tc.name: NoExtensionStorageOnlyTest
 * @tc.desc: AC-1.9/AD-07: base hooks are no-op and list maintenance succeeds without a vendor extension.
 * @tc.type: FUNC
 */
HWTEST_F(DisallowedRunningAppsPluginTest, NoExtensionStorageOnlyTest, TestSize.Level1)
{
    DisallowedRunningAppsPlugin plugin;
    InitStorageAttributes(plugin);
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    std::vector<std::string> input = {APP_A};
    EXPECT_EQ(plugin.OnBasicSetPolicy(input, currentData, mergeData, 100), ERR_OK);
    EXPECT_EQ(currentData, std::vector<std::string>{APP_A});
    EXPECT_EQ(mergeData, std::vector<std::string>{APP_A});
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
