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

#define private public
#define protected public
#include "optimization_battery_exclusion_apps_plugin.h"
#undef protected
#undef private

#include "optimization_battery_exclusion_apps_plugin_test.h"

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "edm_bundle_manager_impl_mock.h"
#include "external_manager_factory_mock.h"
#include "ipolicy_manager.h"
#include "policy_manager.h"
#include "utils.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
void OptimizationBatteryExclusionAppsPluginTest::SetUpTestSuite(void)
{
    Utils::SetEdmInitialEnv();
}

void OptimizationBatteryExclusionAppsPluginTest::TearDownTestSuite(void)
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
    std::cout << "now ut process is original ut env : " << Utils::IsOriginalUTEnv() << std::endl;
}

/**
 * @tc.name: TestSetEmptyData
 * @tc.desc: Test OnBasicSetPolicy with empty data.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestSetEmptyData, TestSize.Level1)
{
    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.maxListSize_ = EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE;
    std::vector<std::string> data;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    ErrCode ret = plugin.OnBasicSetPolicy(data, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestSetValidData
 * @tc.desc: Test OnBasicSetPolicy with valid bundle names.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestSetValidData, TestSize.Level1)
{
    auto bundleMgrMock = std::make_shared<EdmBundleManagerImplMock>();
    auto factoryMock = std::make_shared<ExternalManagerFactoryMock>();
    EXPECT_CALL(*factoryMock, CreateBundleManager).WillRepeatedly(Return(bundleMgrMock));
    EXPECT_CALL(*bundleMgrMock, GetBundleNameByAppId)
        .WillRepeatedly(DoAll(SetArgReferee<1>("com.example.app"), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock, IsBundleInstalled).WillRepeatedly(Return(true));

    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.maxListSize_ = EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE;
    plugin.externalManagerFactory_ = factoryMock;
    std::vector<std::string> data = {"com.example.app1", "com.example.app2"};
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    ErrCode ret = plugin.OnBasicSetPolicy(data, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestSetExceedMaxSize
 * @tc.desc: Test OnBasicSetPolicy when data exceeds max size.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestSetExceedMaxSize, TestSize.Level1)
{
    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.maxListSize_ = EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE;
    plugin.overMaxReturnErrCode_ = EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
    std::vector<std::string> data(EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE + 1);
    for (size_t i = 0; i < data.size(); ++i) {
        data[i] = "com.example.app" + std::to_string(i);
    }
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    ErrCode ret = plugin.OnBasicSetPolicy(data, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
}

/**
 * @tc.name: TestSetMergePolicy
 * @tc.desc: Test OnBasicSetPolicy with existing data merges correctly.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestSetMergePolicy, TestSize.Level1)
{
    auto bundleMgrMock = std::make_shared<EdmBundleManagerImplMock>();
    auto factoryMock = std::make_shared<ExternalManagerFactoryMock>();
    EXPECT_CALL(*factoryMock, CreateBundleManager).WillRepeatedly(Return(bundleMgrMock));
    EXPECT_CALL(*bundleMgrMock, GetBundleNameByAppId)
        .WillRepeatedly(DoAll(SetArgReferee<1>("com.example.app"), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock, IsBundleInstalled).WillRepeatedly(Return(true));

    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.maxListSize_ = EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE;
    plugin.externalManagerFactory_ = factoryMock;
    std::vector<std::string> data = {"com.example.app3"};
    std::vector<std::string> currentData = {"com.example.app1", "com.example.app2"};
    std::vector<std::string> mergeData = {"com.example.app1", "com.example.app2"};
    ErrCode ret = plugin.OnBasicSetPolicy(data, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(currentData.size(), 3);
    ASSERT_EQ(mergeData.size(), 3);
}

/**
 * @tc.name: TestSetCurrentDataFull
 * @tc.desc: Test OnBasicSetPolicy when currentData is already at max size.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestSetCurrentDataFull, TestSize.Level1)
{
    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.maxListSize_ = EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE;
    plugin.overMaxReturnErrCode_ = EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
    std::vector<std::string> currentData;
    for (int32_t i = 0; i < EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE; ++i) {
        currentData.push_back("com.example.app" + std::to_string(i));
    }
    std::vector<std::string> mergeData = currentData;
    std::vector<std::string> data = {"com.example.newapp"};
    ErrCode ret = plugin.OnBasicSetPolicy(data, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
}

/**
 * @tc.name: TestRemoveEmptyData
 * @tc.desc: Test OnBasicRemovePolicy with empty data.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestRemoveEmptyData, TestSize.Level1)
{
    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.maxListSize_ = EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE;
    std::vector<std::string> data;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    ErrCode ret = plugin.OnBasicRemovePolicy(data, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestRemoveExistingData
 * @tc.desc: Test OnBasicRemovePolicy removes matching entries.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestRemoveExistingData, TestSize.Level1)
{
    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.maxListSize_ = EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE;
    std::vector<std::string> data = {"com.example.app1"};
    std::vector<std::string> currentData = {"com.example.app1", "com.example.app2"};
    std::vector<std::string> mergeData = {"com.example.app1", "com.example.app2"};
    ErrCode ret = plugin.OnBasicRemovePolicy(data, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(currentData.size(), 1);
    ASSERT_EQ(currentData[0], "com.example.app2");
}

/**
 * @tc.name: TestRemoveNonExistentData
 * @tc.desc: Test OnBasicRemovePolicy with data not in currentData.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestRemoveNonExistentData, TestSize.Level1)
{
    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.maxListSize_ = EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE;
    std::vector<std::string> data = {"com.example.notexist"};
    std::vector<std::string> currentData = {"com.example.app1", "com.example.app2"};
    std::vector<std::string> mergeData = {"com.example.app1", "com.example.app2"};
    std::vector<std::string> originalCurrentData = currentData;
    ErrCode ret = plugin.OnBasicRemovePolicy(data, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, ERR_OK);
    ASSERT_EQ(currentData, originalCurrentData);
}

/**
 * @tc.name: TestRemoveExceedMaxSize
 * @tc.desc: Test OnBasicRemovePolicy when data exceeds max size.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestRemoveExceedMaxSize, TestSize.Level1)
{
    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.maxListSize_ = EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE;
    plugin.overMaxReturnErrCode_ = EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
    std::vector<std::string> data(EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE + 1);
    for (size_t i = 0; i < data.size(); ++i) {
        data[i] = "com.example.app" + std::to_string(i);
    }
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    ErrCode ret = plugin.OnBasicRemovePolicy(data, currentData, mergeData, DEFAULT_USER_ID);
    ASSERT_EQ(ret, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
}
/**
 * @tc.name: TestOnHandlePolicyDeserializeFails
 * @tc.desc: OnHandlePolicy maps an unreadable input parcel to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestOnHandlePolicyDeserializeFails, TestSize.Level1)
{
    OptimizationBatteryExclusionAppsPlugin plugin;
    MessageParcel data;
    MessageParcel reply;
    // A negative vector size makes ReadStringVector fail inside ArrayStringSerializer::GetPolicy.
    ASSERT_TRUE(data.WriteInt32(-1));
    HandlePolicyData handlePolicyData{"", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS);
    EXPECT_EQ(plugin.OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID),
        EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestOnHandlePolicyInvalidOperateType
 * @tc.desc: OnHandlePolicy rejects an operate type that is neither SET nor REMOVE.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestOnHandlePolicyInvalidOperateType, TestSize.Level1)
{
    OptimizationBatteryExclusionAppsPlugin plugin;
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> input = {"com.example.app1"};
    ASSERT_TRUE(data.WriteStringVector(input));
    HandlePolicyData handlePolicyData{"", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET,
        EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS);
    EXPECT_EQ(plugin.OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID),
        EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestOnHandlePolicySetSuccess
 * @tc.desc: OnHandlePolicy with SET serializes the merged list back and marks the policy changed.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestOnHandlePolicySetSuccess, TestSize.Level1)
{
    auto bundleMgrMock = std::make_shared<EdmBundleManagerImplMock>();
    auto factoryMock = std::make_shared<ExternalManagerFactoryMock>();
    EXPECT_CALL(*factoryMock, CreateBundleManager).WillRepeatedly(Return(bundleMgrMock));
    EXPECT_CALL(*bundleMgrMock, GetBundleNameByAppId)
        .WillRepeatedly(DoAll(SetArgReferee<1>("com.example.app"), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock, IsBundleInstalled).WillRepeatedly(Return(true));

    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.externalManagerFactory_ = factoryMock;
    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> input = {"com.example.app1"};
    ASSERT_TRUE(data.WriteStringVector(input));
    HandlePolicyData handlePolicyData{"", "", false};
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS);
    EXPECT_EQ(plugin.OnHandlePolicy(funcCode, data, reply, handlePolicyData, DEFAULT_USER_ID), ERR_OK);
    EXPECT_TRUE(handlePolicyData.isChanged);
    std::vector<std::string> stored;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->Deserialize(handlePolicyData.policyData, stored));
    EXPECT_EQ(stored, input);
}

/**
 * @tc.name: TestSetOtherModulePolicyNullBundleMgr
 * @tc.desc: SetOtherModulePolicy maps a missing bundle manager to EXECUTE_TIME_OUT.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestSetOtherModulePolicyNullBundleMgr, TestSize.Level1)
{
    auto factoryMock = std::make_shared<ExternalManagerFactoryMock>();
    EXPECT_CALL(*factoryMock, CreateBundleManager).WillRepeatedly(Return(nullptr));
    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.externalManagerFactory_ = factoryMock;
    std::vector<std::string> data = {"com.example.app1"};
    std::vector<std::string> failedData;
    EXPECT_EQ(plugin.SetOtherModulePolicy(data, DEFAULT_USER_ID, failedData),
        EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: TestSetOtherModulePolicyBundleNameFails
 * @tc.desc: SetOtherModulePolicy maps an unresolvable app identifier to DOCK_APP_NOT_INSTALLED.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestSetOtherModulePolicyBundleNameFails, TestSize.Level1)
{
    auto bundleMgrMock = std::make_shared<EdmBundleManagerImplMock>();
    auto factoryMock = std::make_shared<ExternalManagerFactoryMock>();
    EXPECT_CALL(*factoryMock, CreateBundleManager).WillRepeatedly(Return(bundleMgrMock));
    EXPECT_CALL(*bundleMgrMock, GetBundleNameByAppId)
        .WillRepeatedly(Return(EdmReturnErrCode::SYSTEM_ABNORMALLY));
    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.externalManagerFactory_ = factoryMock;
    std::vector<std::string> data = {"unknown_app_identifier"};
    std::vector<std::string> failedData;
    EXPECT_EQ(plugin.SetOtherModulePolicy(data, DEFAULT_USER_ID, failedData),
        EdmReturnErrCode::DOCK_APP_NOT_INSTALLED);
}

/**
 * @tc.name: TestSetOtherModulePolicyNotInstalled
 * @tc.desc: SetOtherModulePolicy maps a resolved but uninstalled bundle to DOCK_APP_NOT_INSTALLED.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestSetOtherModulePolicyNotInstalled, TestSize.Level1)
{
    auto bundleMgrMock = std::make_shared<EdmBundleManagerImplMock>();
    auto factoryMock = std::make_shared<ExternalManagerFactoryMock>();
    EXPECT_CALL(*factoryMock, CreateBundleManager).WillRepeatedly(Return(bundleMgrMock));
    EXPECT_CALL(*bundleMgrMock, GetBundleNameByAppId)
        .WillRepeatedly(DoAll(SetArgReferee<1>("com.example.app"), Return(ERR_OK)));
    EXPECT_CALL(*bundleMgrMock, IsBundleInstalled).WillRepeatedly(Return(false));
    OptimizationBatteryExclusionAppsPlugin plugin;
    plugin.externalManagerFactory_ = factoryMock;
    std::vector<std::string> data = {"com.example.app1"};
    std::vector<std::string> failedData;
    EXPECT_EQ(plugin.SetOtherModulePolicy(data, DEFAULT_USER_ID, failedData),
        EdmReturnErrCode::DOCK_APP_NOT_INSTALLED);
}

/**
 * @tc.name: TestGetOthersMergePolicyDataMergesOtherAdmins
 * @tc.desc: GetOthersMergePolicyData excludes the calling admin and merges the remaining admins' lists.
 * @tc.type: FUNC
 */
HWTEST_F(OptimizationBatteryExclusionAppsPluginTest, TestGetOthersMergePolicyDataMergesOtherAdmins, TestSize.Level1)
{
    const std::string adminOne = "com.edm.test.admin.one";
    const std::string adminTwo = "com.edm.test.admin.two";
    std::string valueOne;
    std::string valueTwo;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->Serialize({"com.example.app1"}, valueOne));
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->Serialize({"com.example.app2"}, valueTwo));
    auto policyManager = PolicyManager::GetInstance();
    policyManager->SetPolicy(adminOne, PolicyName::POLICY_OPTIMIZATION_BATTERY_EXCLUSION_APPS,
        valueOne, valueOne, DEFAULT_USER_ID);
    policyManager->SetPolicy(adminTwo, PolicyName::POLICY_OPTIMIZATION_BATTERY_EXCLUSION_APPS,
        valueTwo, valueTwo, DEFAULT_USER_ID);

    OptimizationBatteryExclusionAppsPlugin plugin;
    std::string othersMergePolicyData;
    ErrCode ret = plugin.GetOthersMergePolicyData(adminOne, DEFAULT_USER_ID, othersMergePolicyData);
    EXPECT_EQ(ret, ERR_OK);
    std::vector<std::string> merged;
    ASSERT_TRUE(ArrayStringSerializer::GetInstance()->Deserialize(othersMergePolicyData, merged));
    EXPECT_EQ(merged, std::vector<std::string>({"com.example.app2"}));

    policyManager->SetPolicy(adminOne, PolicyName::POLICY_OPTIMIZATION_BATTERY_EXCLUSION_APPS,
        "", "", DEFAULT_USER_ID);
    policyManager->SetPolicy(adminTwo, PolicyName::POLICY_OPTIMIZATION_BATTERY_EXCLUSION_APPS,
        "", "", DEFAULT_USER_ID);
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
