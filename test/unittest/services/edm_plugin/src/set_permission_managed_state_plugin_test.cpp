/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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
#include "set_permission_managed_state_plugin.h"
#include "permission_managed_state_serializer.h"
#include "permission_managed_state_info.h"
#include "utils.h"
 
using namespace testing::ext;
 
namespace OHOS {
namespace EDM {
namespace TEST {
class SetPermissionManagedStatePluginTest : public testing::Test {
protected:
    static void SetUpTestSuite(void);
 
    static void TearDownTestSuite(void);
};
const std::string POLICY_DATA = "[{\"tokenId\":1,\"clipboardPolicy\":1},{\"tokenId\":2,\"clipboardPolicy\":2}]";
void SetPermissionManagedStatePluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmServiceEnable();
    Utils::SetEdmInitialEnv();
}
 
void SetPermissionManagedStatePluginTest::TearDownTestSuite(void)
{
    Utils::SetEdmServiceDisable();
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is orignal ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestOnSetPolicyEmpty
 * @tc.desc: Test SetPermissionManagedStatePluginTest::OnSetPolicy when data is empty.
 * @tc.type: FUNC
 */
HWTEST_F(SetPermissionManagedStatePluginTest, TestOnSetPolicyEmpty, TestSize.Level1)
{
    SetPermissionManagedStatePlugin plugin;
    std::map<std::string, PermissionManagedStateInfo> data;
    std::map<std::string, PermissionManagedStateInfo> currentData;
    std::map<std::string, PermissionManagedStateInfo> mergeData;
    ErrCode ret = plugin.OnSetPolicy(data, currentData, mergeData, 0);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnSetPolicyWithInvalidInfo
 * @tc.desc: Test SetPermissionManagedStatePluginTest::OnSetPolicy with invalid info.
 * @tc.type: FUNC
 */
HWTEST_F(SetPermissionManagedStatePluginTest, TestOnSetPolicyWithInvalidInfo, TestSize.Level1)
{
    SetPermissionManagedStatePlugin plugin;
    std::map<std::string, PermissionManagedStateInfo> data;
    PermissionManagedStateInfo info;
    info.appIdentifier = "0";
    info.permissionName = "ohos.permission.CAMERA";
    info.accountId = 0;
    info.tokenId = 0;
    info.appIndex = 0;
    info.managedState = static_cast<int32_t>(ManagedState::GRANTED);
    data.insert(std::make_pair("1", info));
    std::map<std::string, PermissionManagedStateInfo> currentData;
    std::map<std::string, PermissionManagedStateInfo> mergeData;
    ErrCode ret = plugin.OnSetPolicy(data, currentData, mergeData, 0);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnAdminRemoveWithInvalidInfo
 * @tc.desc: Test SetPermissionManagedStatePluginTest::OnAdminRemove with invalid info.
 * @tc.type: FUNC
 */
HWTEST_F(SetPermissionManagedStatePluginTest, TestOnAdminRemoveWithInvalidInfo, TestSize.Level1)
{
    SetPermissionManagedStatePlugin plugin;
    std::map<std::string, PermissionManagedStateInfo> data;
    PermissionManagedStateInfo info;
    info.appIdentifier = "0";
    info.permissionName = "ohos.permission.CAMERA";
    info.accountId = 0;
    info.tokenId = 0;
    info.appIndex = 0;
    info.managedState = static_cast<int32_t>(ManagedState::GRANTED);
    data.insert(std::make_pair("1", info));
    std::map<std::string, PermissionManagedStateInfo> mergeData;
    ErrCode ret = plugin.OnAdminRemove("", data, mergeData, 0);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnSetPolicyWithConfigConflict
 * @tc.desc: Test OnSetPolicy when pair already exists in mergeData (config conflict).
 * @tc.type: FUNC
 */
HWTEST_F(SetPermissionManagedStatePluginTest, TestOnSetPolicyWithConfigConflict, TestSize.Level1)
{
    SetPermissionManagedStatePlugin plugin;
    std::map<std::string, PermissionManagedStateInfo> data;
    PermissionManagedStateInfo info;
    info.appIdentifier = "0";
    info.permissionName = "ohos.permission.CAMERA";
    info.tokenId = 0;
    info.managedState = static_cast<int32_t>(ManagedState::GRANTED);
    data.insert(std::make_pair("1", info));
    std::map<std::string, PermissionManagedStateInfo> currentData;
    std::map<std::string, PermissionManagedStateInfo> mergeData;
    mergeData.insert(std::make_pair("1", info));
    ErrCode ret = plugin.OnSetPolicy(data, currentData, mergeData, 0);
    ASSERT_TRUE(ret == EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);
}

/**
 * @tc.name: TestOnSetPolicyWithDefaultStateInCurrentData
 * @tc.desc: Test OnSetPolicy with DEFAULT managedState and pair in currentData (erase path).
 * @tc.type: FUNC
 */
HWTEST_F(SetPermissionManagedStatePluginTest, TestOnSetPolicyWithDefaultStateInCurrentData, TestSize.Level1)
{
    SetPermissionManagedStatePlugin plugin;
    std::map<std::string, PermissionManagedStateInfo> data;
    PermissionManagedStateInfo info;
    info.appIdentifier = "0";
    info.permissionName = "ohos.permission.CAMERA";
    info.tokenId = 0;
    info.managedState = static_cast<int32_t>(ManagedState::DEFAULT);
    data.insert(std::make_pair("1", info));
    std::map<std::string, PermissionManagedStateInfo> currentData;
    currentData.insert(std::make_pair("1", info));
    std::map<std::string, PermissionManagedStateInfo> mergeData;
    ErrCode ret = plugin.OnSetPolicy(data, currentData, mergeData, 0);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnSetPolicyWithDefaultStateNotInCurrentData
 * @tc.desc: Test OnSetPolicy with DEFAULT managedState and pair not in currentData.
 * @tc.type: FUNC
 */
HWTEST_F(SetPermissionManagedStatePluginTest, TestOnSetPolicyWithDefaultStateNotInCurrentData, TestSize.Level1)
{
    SetPermissionManagedStatePlugin plugin;
    std::map<std::string, PermissionManagedStateInfo> data;
    PermissionManagedStateInfo info;
    info.appIdentifier = "0";
    info.permissionName = "ohos.permission.CAMERA";
    info.tokenId = 0;
    info.managedState = static_cast<int32_t>(ManagedState::DEFAULT);
    data.insert(std::make_pair("1", info));
    std::map<std::string, PermissionManagedStateInfo> currentData;
    std::map<std::string, PermissionManagedStateInfo> mergeData;
    ErrCode ret = plugin.OnSetPolicy(data, currentData, mergeData, 0);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnSetPolicyWithNonDefaultStateInCurrentData
 * @tc.desc: Test OnSetPolicy with non-DEFAULT managedState and pair already in currentData (update path).
 * @tc.type: FUNC
 */
HWTEST_F(SetPermissionManagedStatePluginTest, TestOnSetPolicyWithNonDefaultStateInCurrentData, TestSize.Level1)
{
    SetPermissionManagedStatePlugin plugin;
    std::map<std::string, PermissionManagedStateInfo> data;
    PermissionManagedStateInfo info;
    info.appIdentifier = "0";
    info.permissionName = "ohos.permission.CAMERA";
    info.tokenId = 0;
    info.managedState = static_cast<int32_t>(ManagedState::GRANTED);
    data.insert(std::make_pair("1", info));
    std::map<std::string, PermissionManagedStateInfo> currentData;
    PermissionManagedStateInfo existingInfo;
    existingInfo.appIdentifier = "0";
    existingInfo.permissionName = "ohos.permission.CAMERA";
    existingInfo.tokenId = 0;
    existingInfo.managedState = static_cast<int32_t>(ManagedState::DENIED);
    currentData.insert(std::make_pair("1", existingInfo));
    std::map<std::string, PermissionManagedStateInfo> mergeData;
    ErrCode ret = plugin.OnSetPolicy(data, currentData, mergeData, 0);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnAdminRemoveWithPairInMergeData
 * @tc.desc: Test OnAdminRemove when pair exists in mergeData (erase from merge path).
 * @tc.type: FUNC
 */
HWTEST_F(SetPermissionManagedStatePluginTest, TestOnAdminRemoveWithPairInMergeData, TestSize.Level1)
{
    SetPermissionManagedStatePlugin plugin;
    std::map<std::string, PermissionManagedStateInfo> data;
    PermissionManagedStateInfo info;
    info.appIdentifier = "0";
    info.permissionName = "ohos.permission.CAMERA";
    info.tokenId = 0;
    info.managedState = static_cast<int32_t>(ManagedState::GRANTED);
    data.insert(std::make_pair("1", info));
    std::map<std::string, PermissionManagedStateInfo> mergeData;
    mergeData.insert(std::make_pair("1", info));
    ErrCode ret = plugin.OnAdminRemove("", data, mergeData, 0);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

/**
 * @tc.name: TestOnSetPolicyWithMultipleEntries
 * @tc.desc: Test OnSetPolicy with multiple entries including DEFAULT and non-DEFAULT states.
 * @tc.type: FUNC
 */
HWTEST_F(SetPermissionManagedStatePluginTest, TestOnSetPolicyWithMultipleEntries, TestSize.Level1)
{
    SetPermissionManagedStatePlugin plugin;
    std::map<std::string, PermissionManagedStateInfo> data;
    PermissionManagedStateInfo info1;
    info1.appIdentifier = "0";
    info1.permissionName = "ohos.permission.CAMERA";
    info1.tokenId = 0;
    info1.managedState = static_cast<int32_t>(ManagedState::GRANTED);
    data.insert(std::make_pair("1", info1));
    PermissionManagedStateInfo info2;
    info2.appIdentifier = "0";
    info2.permissionName = "ohos.permission.LOCATION";
    info2.tokenId = 0;
    info2.managedState = static_cast<int32_t>(ManagedState::DEFAULT);
    data.insert(std::make_pair("2", info2));
    std::map<std::string, PermissionManagedStateInfo> currentData;
    currentData.insert(std::make_pair("2", info2));
    std::map<std::string, PermissionManagedStateInfo> mergeData;
    ErrCode ret = plugin.OnSetPolicy(data, currentData, mergeData, 0);
    ASSERT_TRUE(ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
}

} // namespace TEST
} // namespace EDM
} // namespace OHOS