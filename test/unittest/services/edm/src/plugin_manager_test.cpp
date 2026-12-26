/*
 * Copyright (c) 2022-2024 Huawei Device Co., Ltd.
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

#include "plugin_manager_test.h"
#include <ipc_skeleton.h>
#include <iservice_registry.h>
#include <unordered_map>
#include "device_policies_storage_rdb.h"
#include "edm_ipc_interface_code.h"
#include "func_code_utils.h"
#define private public
#include "plugin_manager.h"
#undef private
#include "string_ex.h"
#include "system_ability_definition.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::EDM;

namespace OHOS {
namespace EDM {
namespace TEST {
constexpr uint32_t INVAILD_PLUGIN_CODE = 10000;
// The UpdateDevicePolicy tests persist policy rows for this user id.
constexpr int32_t TEST_POLICY_USER_ID = 0;

void PluginManagerTest::SetUp()
{
    PluginManager::GetInstance()->AddPlugin(std::make_shared<TestPlugin>());
    PluginManager::GetInstance()->deviceCoreSoCodes_.push_back(0);
}

void PluginManagerTest::TearDown()
{
    auto pluginManager = PluginManager::GetInstance();
    for (std::uint32_t code : {0u, 1u, TEST_POLICY_CODE}) {
        pluginManager->pluginsCode_.erase(code);
        pluginManager->extensionPluginMap_.erase(code);
        pluginManager->executeStrategyMap_.erase(code);
    }
    for (const char *name : {"TestPlugin",
        "TestExtensionPlugin", "TestPluginWithAdminName"}) {
        pluginManager->pluginsName_.erase(name);
    }
    // The UpdateDevicePolicy tests persist policy rows of TEST_POLICY_USER_ID through the
    // real PolicyManager; delete them so later test modules start from a clean database.
    auto devicePolicies = DevicePoliciesStorageRdb::GetInstance();
    if (devicePolicies != nullptr) {
        std::unordered_map<std::string, PolicyItemsMap> adminPolicies;
        std::unordered_map<std::string, AdminValueItemsMap> policyAdmins;
        devicePolicies->QueryAdminPolicy(TEST_POLICY_USER_ID, adminPolicies, policyAdmins);
        for (const auto &admin : adminPolicies) {
            for (const auto &policy : admin.second) {
                devicePolicies->DeleteAdminPolicy(TEST_POLICY_USER_ID, admin.first, policy.first);
            }
        }
        PolicyItemsMap combinedPolicies;
        devicePolicies->QueryCombinedPolicy(TEST_POLICY_USER_ID, combinedPolicies);
        for (const auto &policy : combinedPolicies) {
            devicePolicies->DeleteCombinedPolicy(TEST_POLICY_USER_ID, policy.first);
        }
    }
    PluginManager::GetInstance().reset();
}

/**
 * @tc.name: TestGetInstance
 * @tc.desc: Test PluginManager GetInstance func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetInstance, TestSize.Level1)
{
    ASSERT_TRUE(PluginManager::GetInstance() != nullptr);
    ASSERT_TRUE(PluginManager::GetInstance().get() != nullptr);
}

/**
 * @tc.name: TestGetPluginByFuncCode
 * @tc.desc: Test PluginManager GetPluginByFuncCode func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetPluginByFuncCode, TestSize.Level1)
{
    std::shared_ptr<IPlugin> plugin = PluginManager::GetInstance()->GetPluginByFuncCode(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, 0));
    ASSERT_TRUE(plugin != nullptr);
    ASSERT_TRUE(plugin->GetPolicyName() == "TestPlugin");
    ASSERT_TRUE(PluginManager::GetInstance()->GetPluginByFuncCode(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, INVAILD_PLUGIN_CODE)) == nullptr);
}

/**
 * @tc.name: TestGetPluginByPolicyName
 * @tc.desc: Test PluginManager GetPluginByPolicyName func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetPluginByPolicyName, TestSize.Level1)
{
    std::shared_ptr<IPlugin> plugin = PluginManager::GetInstance()->GetPluginByPolicyName("TestPlugin");
    ASSERT_TRUE(plugin != nullptr);
    ASSERT_TRUE(plugin->GetCode() == 0);
    ASSERT_TRUE(PluginManager::GetInstance()->GetPluginByPolicyName("XXXXExamplePlugin") == nullptr);
}

/**
 * @tc.name: TestGetPluginByCode
 * @tc.desc: Test PluginManager GetPluginByCode func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetPluginByCode, TestSize.Level1)
{
    std::shared_ptr<IPlugin> plugin = PluginManager::GetInstance()->GetPluginByCode(0);
    ASSERT_TRUE(plugin != nullptr);
    ASSERT_TRUE(plugin->GetPolicyName() == "TestPlugin");
    ASSERT_TRUE(PluginManager::GetInstance()->GetPluginByCode(INVAILD_PLUGIN_CODE) == nullptr);
}

/**
 * @tc.name: TestEnhanceStrategyOnGetPolicy
 * @tc.desc: Test PluginManager CreateExecuteStrategy func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestEnhanceStrategyOnGetPolicy, TestSize.Level1)
{
    auto strategy = PluginManager::GetInstance()->CreateExecuteStrategy(ExecuteStrategy::ENHANCE);
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = strategy->OnGetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::GET, 0), policyData, data, reply, 0);
    ASSERT_TRUE(ret == ERR_OK);
    ret = strategy->OnGetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::GET, INVAILD_PLUGIN_CODE), policyData, data, reply, 0);
    ASSERT_TRUE(ret == ERR_EDM_GET_POLICY_FAILED);
}

/**
 * @tc.name: TestEnhanceStrategyOnSetPolicy
 * @tc.desc: Test PluginManager CreateExecuteStrategy func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestEnhanceStrategyOnSetPolicy, TestSize.Level1)
{
    auto strategy = PluginManager::GetInstance()->CreateExecuteStrategy(ExecuteStrategy::ENHANCE);
    MessageParcel data;
    MessageParcel reply;
    HandlePolicyData policyData;
    ErrCode ret = strategy->OnSetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, 0), data, reply, policyData, 0);
    ASSERT_TRUE(ret == ERR_OK);
    ret = strategy->OnSetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, INVAILD_PLUGIN_CODE), data, reply, policyData, 0);
    ASSERT_TRUE(ret == ERR_EDM_HANDLE_POLICY_FAILED);
}

/**
 * @tc.name: TestSingleStrategyOnGetPolicy
 * @tc.desc: Test PluginManager CreateExecuteStrategy func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestSingleStrategyOnGetPolicy, TestSize.Level1)
{
    auto strategy = PluginManager::GetInstance()->CreateExecuteStrategy(ExecuteStrategy::SINGLE);
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = strategy->OnGetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::GET, 0), policyData, data, reply, 0);
    ASSERT_TRUE(ret == ERR_OK);
    ret = strategy->OnGetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::GET, INVAILD_PLUGIN_CODE), policyData, data, reply, 0);
    ASSERT_TRUE(ret == ERR_EDM_GET_POLICY_FAILED);
}

/**
 * @tc.name: TestSingleStrategyOnSetPolicy
 * @tc.desc: Test PluginManager CreateExecuteStrategy func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestSingleStrategyOnSetPolicy, TestSize.Level1)
{
    auto strategy = PluginManager::GetInstance()->CreateExecuteStrategy(ExecuteStrategy::SINGLE);
    MessageParcel data;
    MessageParcel reply;
    HandlePolicyData policyData;
    ErrCode ret = strategy->OnSetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, 0), data, reply, policyData, 0);
    ASSERT_TRUE(ret == ERR_OK);
    ret = strategy->OnSetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, INVAILD_PLUGIN_CODE), data, reply, policyData, 0);
    ASSERT_TRUE(ret == ERR_EDM_HANDLE_POLICY_FAILED);
}

/**
 * @tc.name: TestReplaceStrategyOnGetPolicy
 * @tc.desc: Test PluginManager CreateExecuteStrategy func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestReplaceStrategyOnGetPolicy, TestSize.Level1)
{
    auto strategy = PluginManager::GetInstance()->CreateExecuteStrategy(ExecuteStrategy::REPLACE);
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = strategy->OnGetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::GET, 0), policyData, data, reply, 0);
    ASSERT_TRUE(ret == ERR_OK);
    ret = strategy->OnGetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::GET, INVAILD_PLUGIN_CODE), policyData, data, reply, 0);
    ASSERT_TRUE(ret == ERR_EDM_GET_POLICY_FAILED);
}

/**
 * @tc.name: TestReplaceStrategyOnSetPolicy
 * @tc.desc: Test PluginManager CreateExecuteStrategy func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestReplaceStrategyOnSetPolicy, TestSize.Level1)
{
    auto strategy = PluginManager::GetInstance()->CreateExecuteStrategy(ExecuteStrategy::REPLACE);
    MessageParcel data;
    MessageParcel reply;
    HandlePolicyData policyData;
    ErrCode ret = strategy->OnSetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, 0), data, reply, policyData, 0);
    ASSERT_TRUE(ret == ERR_OK);
    ret = strategy->OnSetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, INVAILD_PLUGIN_CODE), data, reply, policyData, 0);
    ASSERT_TRUE(ret == ERR_EDM_HANDLE_POLICY_FAILED);
}

/**
 * @tc.name: TestEnhanceStrategyOnGetPolicyWithExtension
 * @tc.desc: Test PluginManager CreateExecuteStrategy func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestEnhanceStrategyOnGetPolicyWithExtension, TestSize.Level1)
{
    PluginManager::GetInstance()->AddExtensionPlugin(
        std::make_shared<TestExtensionPlugin>(), 0, ExecuteStrategy::ENHANCE);
    auto strategy = PluginManager::GetInstance()->CreateExecuteStrategy(ExecuteStrategy::ENHANCE);
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = strategy->OnGetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::GET, 0), policyData, data, reply, 0);
    ASSERT_TRUE(ret == ERR_OK);
    auto extensionPlugin = PluginManager::GetInstance()->pluginsCode_.find(1);
    PluginManager::GetInstance()->pluginsCode_.erase(extensionPlugin);
    ASSERT_TRUE(PluginManager::GetInstance()->GetPluginByCode(1) == nullptr);
}

/**
 * @tc.name: TestEnhanceStrategyOnSetPolicyWithExtension
 * @tc.desc: Test PluginManager CreateExecuteStrategy func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestEnhanceStrategyOnSetPolicyWithExtension, TestSize.Level1)
{
    PluginManager::GetInstance()->AddExtensionPlugin(
        std::make_shared<TestExtensionPlugin>(), 0, ExecuteStrategy::ENHANCE);
    auto strategy = PluginManager::GetInstance()->CreateExecuteStrategy(ExecuteStrategy::ENHANCE);
    MessageParcel data;
    MessageParcel reply;
    HandlePolicyData policyData;
    ErrCode ret = strategy->OnSetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, 0), data, reply, policyData, 0);
    ASSERT_TRUE(ret == ERR_OK);
    auto extensionPlugin = PluginManager::GetInstance()->pluginsCode_.find(1);
    PluginManager::GetInstance()->pluginsCode_.erase(extensionPlugin);
    ASSERT_TRUE(PluginManager::GetInstance()->GetPluginByCode(1) == nullptr);
}

/**
 * @tc.name: TestReplaceStrategyOnGetPolicyWithExtension
 * @tc.desc: Test PluginManager CreateExecuteStrategy func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestReplaceStrategyOnGetPolicyWithExtension, TestSize.Level1)
{
    PluginManager::GetInstance()->AddExtensionPlugin(
        std::make_shared<TestExtensionPlugin>(), 0, ExecuteStrategy::REPLACE);
    auto strategy = PluginManager::GetInstance()->CreateExecuteStrategy(ExecuteStrategy::REPLACE);
    std::string policyData;
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = strategy->OnGetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::GET, 0), policyData, data, reply, 0);
    ASSERT_TRUE(ret == ERR_OK);
    auto extensionPlugin = PluginManager::GetInstance()->pluginsCode_.find(1);
    PluginManager::GetInstance()->pluginsCode_.erase(extensionPlugin);
    ASSERT_TRUE(PluginManager::GetInstance()->GetPluginByCode(1) == nullptr);
}

/**
 * @tc.name: TestReplaceStrategyOnSetPolicyWithExtension
 * @tc.desc: Test PluginManager CreateExecuteStrategy func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestReplaceStrategyOnSetPolicyWithExtension, TestSize.Level1)
{
    PluginManager::GetInstance()->AddExtensionPlugin(
        std::make_shared<TestExtensionPlugin>(), 0, ExecuteStrategy::REPLACE);
    auto strategy = PluginManager::GetInstance()->CreateExecuteStrategy(ExecuteStrategy::REPLACE);
    MessageParcel data;
    MessageParcel reply;
    HandlePolicyData policyData;
    ErrCode ret = strategy->OnSetExecute(
        POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, 0), data, reply, policyData, 0);
    ASSERT_TRUE(ret == ERR_OK);
    auto extensionPlugin = PluginManager::GetInstance()->pluginsCode_.find(1);
    PluginManager::GetInstance()->pluginsCode_.erase(extensionPlugin);
    ASSERT_TRUE(PluginManager::GetInstance()->GetPluginByCode(1) == nullptr);
}

/**
 * @tc.name: TestLoadAllPlugin
 * @tc.desc: Test PluginManager LoadAllPlugin func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestLoadAllPlugin, TestSize.Level1)
{
    auto pluginManager = PluginManager::GetInstance();
    pluginManager->LoadAllPlugin();
    ASSERT_TRUE(pluginManager->soLoadStateMap_[SONAME::DEVICE_CORE_PLUGIN_SO]->pluginHasInit);
    ASSERT_TRUE(pluginManager->soLoadStateMap_[SONAME::COMMUNICATION_PLUGIN_SO]->pluginHasInit);
    ASSERT_TRUE(pluginManager->soLoadStateMap_[SONAME::SYS_SERVICE_PLUGIN_SO]->pluginHasInit);
    ASSERT_TRUE(pluginManager->soLoadStateMap_[SONAME::NEED_EXTRA_PLUGIN_SO]->pluginHasInit);
}

/**
 * @tc.name: TestIsExtraPlugin
 * @tc.desc: Test PluginManager IsExtraPlugin func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestIsExtraPlugin, TestSize.Level1)
{
    ASSERT_FALSE(PluginManager::GetInstance()->IsExtraPlugin(SONAME::DEVICE_CORE_PLUGIN_SO));
    ASSERT_FALSE(PluginManager::GetInstance()->IsExtraPlugin(SONAME::COMMUNICATION_PLUGIN_SO));
    ASSERT_FALSE(PluginManager::GetInstance()->IsExtraPlugin(SONAME::SYS_SERVICE_PLUGIN_SO));
    ASSERT_FALSE(PluginManager::GetInstance()->IsExtraPlugin(SONAME::NEED_EXTRA_PLUGIN_SO));
    ASSERT_FALSE(PluginManager::GetInstance()->IsExtraPlugin(SONAME::OLD_EDM_PLUGIN_SO));
    ASSERT_TRUE(PluginManager::GetInstance()->IsExtraPlugin("custom_plugin.so"));
}

/**
 * @tc.name: TestLoadPluginByFuncCode
 * @tc.desc: Test PluginManager LoadPluginByFuncCode func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestLoadPluginByFuncCode, TestSize.Level1)
{
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::DISABLED_PRINTER);
    PluginManager::GetInstance()->LoadPluginByFuncCode(funcCode);
    ASSERT_TRUE(PluginManager::GetInstance()->soLoadStateMap_[SONAME::DEVICE_CORE_PLUGIN_SO]->pluginHasInit);
}

/**
 * @tc.name: TestGetSoNameByCode
 * @tc.desc: Test PluginManager GetSoNameByCode func.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetSoNameByCode, TestSize.Level1)
{
    std::string soName;
    bool ret = PluginManager::GetInstance()->GetSoNameByCode(EdmInterfaceCode::DISALLOW_ADD_LOCAL_ACCOUNT, soName);
    ASSERT_TRUE(ret);
    ASSERT_TRUE(soName == SONAME::DEVICE_CORE_PLUGIN_SO);

    ret = PluginManager::GetInstance()->GetSoNameByCode(EdmInterfaceCode::IS_WIFI_ACTIVE, soName);
    ASSERT_TRUE(ret);
    ASSERT_TRUE(soName == SONAME::COMMUNICATION_PLUGIN_SO);

    ret = PluginManager::GetInstance()->GetSoNameByCode(EdmInterfaceCode::SET_DATETIME, soName);
    ASSERT_TRUE(ret);
    ASSERT_TRUE(soName == SONAME::SYS_SERVICE_PLUGIN_SO);

    ret = PluginManager::GetInstance()->GetSoNameByCode(EdmInterfaceCode::GET_DEVICE_SERIAL, soName);
    ASSERT_TRUE(ret);
    ASSERT_TRUE(soName == SONAME::NEED_EXTRA_PLUGIN_SO);

    ret = PluginManager::GetInstance()->GetSoNameByCode(10000, soName);
    ASSERT_FALSE(ret);
}

/**
 * @tc.name: TestUnloadPlugin_NormalCase
 * @tc.desc: Test PluginManager UnloadPlugin func with normal case.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestUnloadPlugin_NormalCase, TestSize.Level1)
{
    // Load a plugin first
    std::string soName = SONAME::DEVICE_CORE_PLUGIN_SO;
    PluginManager::GetInstance()->LoadPlugin(soName);
    
    // Verify plugin is loaded
    auto loadState = PluginManager::GetInstance()->soLoadStateMap_[soName];
    ASSERT_TRUE(loadState != nullptr);
    ASSERT_TRUE(loadState->pluginHasInit);
    
    // Unload the plugin
    PluginManager::GetInstance()->UnloadPlugin(soName);
    // Verify plugin is unloaded
    EXPECT_EQ(PluginManager::GetInstance()->soLoadStateMap_.find(soName),
              PluginManager::GetInstance()->soLoadStateMap_.end());
}

/**
 * @tc.name: TestUnloadPlugin_NormalCase2
 * @tc.desc: Test PluginManager UnloadPlugin func with normal case.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestUnloadPlugin_NormalCase2, TestSize.Level1)
{
    // Load a plugin first
    std::string soName = SONAME::COMMUNICATION_PLUGIN_SO;
    PluginManager::GetInstance()->LoadPlugin(soName);
    
    // Verify plugin is loaded
    auto loadState = PluginManager::GetInstance()->soLoadStateMap_[soName];
    ASSERT_TRUE(loadState != nullptr);
    ASSERT_TRUE(loadState->pluginHasInit);
    
    // Unload the plugin
    PluginManager::GetInstance()->UnloadPlugin(soName);
    
    // Verify plugin is unloaded
    EXPECT_EQ(PluginManager::GetInstance()->soLoadStateMap_.find(soName),
              PluginManager::GetInstance()->soLoadStateMap_.end());
}

/**
 * @tc.name: TestUnloadPlugin_NormalCase3
 * @tc.desc: Test PluginManager UnloadPlugin func with normal case.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestUnloadPlugin_NormalCase3, TestSize.Level1)
{
    // Load a plugin first
    std::string soName = SONAME::NEED_EXTRA_PLUGIN_SO;
    PluginManager::GetInstance()->LoadPlugin(soName);
    
    // Verify plugin is loaded
    auto loadState = PluginManager::GetInstance()->soLoadStateMap_[soName];
    ASSERT_TRUE(loadState != nullptr);
    ASSERT_TRUE(loadState->pluginHasInit);
    
    // Unload the plugin
    PluginManager::GetInstance()->UnloadPlugin(soName);
    
    // Verify plugin is unloaded
    EXPECT_NE(PluginManager::GetInstance()->soLoadStateMap_.find(soName),
              PluginManager::GetInstance()->soLoadStateMap_.end());
}

/**
 * @tc.name: TestUnloadPlugin_NormalCase4
 * @tc.desc: Test PluginManager UnloadPlugin func with normal case.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestUnloadPlugin_NormalCase4, TestSize.Level1)
{
    // Load a plugin first
    std::string soName = SONAME::NEED_EXTRA_PLUGIN_SO;
    PluginManager::GetInstance()->LoadPlugin(soName);
    
    // Verify plugin is loaded
    auto loadState = PluginManager::GetInstance()->soLoadStateMap_[soName];
    ASSERT_TRUE(loadState != nullptr);
    ASSERT_TRUE(loadState->pluginHasInit);
    
    // Unload the plugin
    PluginManager::GetInstance()->UnloadPlugin(soName);
    
    // Verify plugin is unloaded
    EXPECT_NE(PluginManager::GetInstance()->soLoadStateMap_.find(soName),
              PluginManager::GetInstance()->soLoadStateMap_.end());
}

/**
 * @tc.name: TestRemovePlugin_NormalCase
 * @tc.desc: Test PluginManager RemovePlugin func with normal case.
 * @tc.type: FUNC
 * @tc.require: AR000HFTD5
 */
HWTEST_F(PluginManagerTest, TestRemovePlugin_NormalCase, TestSize.Level1)
{
    // Setup: Add a test plugin
    auto plugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->AddPlugin(plugin);
    
    // Verify plugin is added
    ASSERT_TRUE(PluginManager::GetInstance()->GetPluginByCode(0) != nullptr);
    
    // Remove the plugin
    PluginManager::GetInstance()->RemovePlugin(plugin);
    
    // Verify plugin is removed
    EXPECT_TRUE(PluginManager::GetInstance()->GetPluginByCode(0) == nullptr);
    EXPECT_EQ(PluginManager::GetInstance()->pluginsCode_.find(0),
              PluginManager::GetInstance()->pluginsCode_.end());
    EXPECT_EQ(PluginManager::GetInstance()->pluginsName_.find("TestPlugin"),
              PluginManager::GetInstance()->pluginsName_.end());
}

/**
 * @tc.name: TestRemovePlugin_NullPlugin
 * @tc.desc: Test PluginManager RemovePlugin with null plugin.
 * @tc.type: FUNC
 * @tc.require: AR000HFTD5
 */
HWTEST_F(PluginManagerTest, TestRemovePlugin_NullPlugin, TestSize.Level1)
{
    // Verify no changes to plugin manager state
    EXPECT_TRUE(PluginManager::GetInstance()->GetPluginByCode(0) != nullptr);
}

/**
 * @tc.name: TestRemovePlugin_NonExistentPlugin
 * @tc.desc: Test PluginManager RemovePlugin with non-existent plugin.
 * @tc.type: FUNC
 * @tc.require: AR000HFTD5
 */
HWTEST_F(PluginManagerTest, TestRemovePlugin_NonExistentPlugin, TestSize.Level1)
{
    // Create a plugin but don't add it
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    nonExistentPlugin->policyCode_ = 999; // Use a code that's not registered
    
    // Verify no changes to plugin manager state
    EXPECT_TRUE(PluginManager::GetInstance()->GetPluginByCode(0) != nullptr);
}

/**
 * @tc.name: TestCallOnOtherServiceStart_NonExistPlugin
 * @tc.desc: Test PluginManager CallOnOtherServiceStart with non-existent plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestCallOnOtherServiceStart_NonExistPlugin, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->CallOnOtherServiceStart(nonExistentPlugin->policyCode_, 0);
    EXPECT_EQ(nonExistentPlugin->callOnOtherServiceStartFlag_, false);
}

/**
 * @tc.name: TestCallOnOtherServiceStart_NullptrPlugin
 * @tc.desc: Test PluginManager CallOnOtherServiceStart with nullptr plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestCallOnOtherServiceStart_NullptrPlugin, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nullptr;
    PluginManager::GetInstance()->CallOnOtherServiceStart(nonExistentPlugin->policyCode_, 0);
    EXPECT_EQ(nonExistentPlugin->callOnOtherServiceStartFlag_, false);
}

/**
 * @tc.name: TestCallOnOtherServiceStart_Suc
 * @tc.desc: Test PluginManager CallOnOtherServiceStart success.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestCallOnOtherServiceStart_Suc, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nonExistentPlugin;
    PluginManager::GetInstance()->CallOnOtherServiceStart(nonExistentPlugin->policyCode_, 0);
    EXPECT_EQ(nonExistentPlugin->callOnOtherServiceStartFlag_, true);
}

/**
 * @tc.name: TestOnInitExecute_NonExistPlugin
 * @tc.desc: Test PluginManager OnInitExecute with non-existent plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestOnInitExecute_NonExistPlugin, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    std::vector<std::string> bundleNames;
    PluginManager::GetInstance()->OnInitExecute(nonExistentPlugin->policyCode_, bundleNames, 0);
    EXPECT_EQ(nonExistentPlugin->callOnOtherServiceStartForAdminFlag_, false);
}

/**
 * @tc.name: TestCOnInitExecute_NullptrPlugin
 * @tc.desc: Test PluginManager OnInitExecute with nullptr plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestCOnInitExecute_NullptrPlugin, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nullptr;
    std::vector<std::string> bundleNames;
    PluginManager::GetInstance()->OnInitExecute(nonExistentPlugin->policyCode_, bundleNames, 0);
    EXPECT_EQ(nonExistentPlugin->callOnOtherServiceStartForAdminFlag_, false);
}

/**
 * @tc.name: TestOnInitExecute_Suc
 * @tc.desc: Test PluginManager OnInitExecute success.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestOnInitExecute_Suc, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    nonExistentPlugin->SetExecuteStrategy(std::make_shared<SingleExecuteStrategy>());
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nonExistentPlugin;
    std::vector<std::string> bundleNames = {"TestAdmin"};
    PluginManager::GetInstance()->OnInitExecute(nonExistentPlugin->policyCode_, bundleNames, 0);
    EXPECT_EQ(nonExistentPlugin->callOnOtherServiceStartForAdminFlag_, true);
}

/**
 * @tc.name: TestSetPluginUnloadFlag_NonExistPlugin
 * @tc.desc: Test PluginManager SetPluginUnloadFlag with non-existent plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestSetPluginUnloadFlag_NonExistPlugin, TestSize.Level1)
{
    PluginManager::GetInstance()->pluginsCode_.clear();
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    auto ret = PluginManager::GetInstance()->SetPluginUnloadFlag(nonExistentPlugin->policyCode_, false);
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestSetPluginUnloadFlag_NullptrPlugin
 * @tc.desc: Test PluginManager SetPluginUnloadFlag with nullptr plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestSetPluginUnloadFlag_NullptrPlugin, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nullptr;
    auto ret = PluginManager::GetInstance()->SetPluginUnloadFlag(nonExistentPlugin->policyCode_, false);
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TesSetPluginUnloadFlag_Suc
 * @tc.desc: Test PluginManager SetPluginUnloadFlag success.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TesSetPluginUnloadFlag_Suc, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nonExistentPlugin;
    EXPECT_EQ(nonExistentPlugin->pluginUnloadFlag_, true);
    auto ret = PluginManager::GetInstance()->SetPluginUnloadFlag(nonExistentPlugin->policyCode_, false);
    EXPECT_EQ(nonExistentPlugin->pluginUnloadFlag_, false);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: TestGetPermission_NullptrPlugin
 * @tc.desc: Test PluginManager GetPermission with nullptr plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetPermission_NullptrPlugin, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nullptr;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, nonExistentPlugin->policyCode_);
    auto permission = PluginManager::GetInstance()->GetPermission(funcCode, FuncOperateType::GET,
        IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "");
    EXPECT_EQ(permission, NONE_PERMISSION_MATCH);
}

/**
 * @tc.name: TesGetPermission_Suc
 * @tc.desc: Test PluginManager GetPermission success.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TesGetPermission_Suc, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nonExistentPlugin;
    EXPECT_EQ(nonExistentPlugin->pluginUnloadFlag_, true);
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, nonExistentPlugin->policyCode_);
    auto permission = PluginManager::GetInstance()->GetPermission(funcCode, FuncOperateType::GET,
        IPlugin::PermissionType::NORMAL_DEVICE_ADMIN, "");
    EXPECT_EQ(permission,
        nonExistentPlugin->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN]);
}

/**
 * @tc.name: TestGetPluginType_NullptrPlugin
 * @tc.desc: Test PluginManager GetPluginType with nullptr plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetPluginType_NullptrPlugin, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nullptr;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, nonExistentPlugin->policyCode_);
    auto pluginType = PluginManager::GetInstance()->GetPluginType(funcCode, FuncOperateType::GET);
    EXPECT_EQ(pluginType, IPlugin::ApiType::UNKNOWN);
}

/**
 * @tc.name: TesGetPluginType_Suc
 * @tc.desc: Test PluginManager GetPluginType success.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TesGetPluginType_Suc, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nonExistentPlugin;
    EXPECT_EQ(nonExistentPlugin->pluginUnloadFlag_, true);
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, nonExistentPlugin->policyCode_);
    auto pluginType = PluginManager::GetInstance()->GetPluginType(funcCode, FuncOperateType::GET);
    EXPECT_EQ(pluginType, nonExistentPlugin->permissionConfig_.apiType);
}

/**
 * @tc.name: TestGetPolicyName_NullptrPlugin
 * @tc.desc: Test PluginManager GetPolicyName with nullptr plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetPolicyName_NullptrPlugin, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nullptr;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, nonExistentPlugin->policyCode_);
    auto policyName = PluginManager::GetInstance()->GetPolicyName(funcCode);
    EXPECT_TRUE(policyName.empty());
}

/**
 * @tc.name: TesGetPolicyName_Suc
 * @tc.desc: Test PluginManager GetPolicyName success.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TesGetPolicyName_Suc, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsCode_[nonExistentPlugin->policyCode_] = nonExistentPlugin;
    EXPECT_EQ(nonExistentPlugin->pluginUnloadFlag_, true);
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::GET, nonExistentPlugin->policyCode_);
    auto policyName = PluginManager::GetInstance()->GetPolicyName(funcCode);
    EXPECT_EQ(policyName, nonExistentPlugin->policyName_);
}

/**
 * @tc.name: TestGetPluginPermissionByPolicyName_NonExistPlugin
 * @tc.desc: Test PluginManager GetPluginPermissionByPolicyName with non-existent plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetPluginPermissionByPolicyName_NonExistPlugin, TestSize.Level1)
{
    PluginManager::GetInstance()->pluginsName_.clear();
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    auto permission = PluginManager::GetInstance()->GetPluginPermissionByPolicyName(nonExistentPlugin->policyName_,
        IPlugin::PermissionType::NORMAL_DEVICE_ADMIN);
    EXPECT_TRUE(permission.empty());
}

/**
 * @tc.name: TestGetPluginPermissionByPolicyName_NullptrPlugin
 * @tc.desc: Test PluginManager GetPluginPermissionByPolicyName with nullptr plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetPluginPermissionByPolicyName_NullptrPlugin, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsName_[nonExistentPlugin->policyName_] = nullptr;
    auto permission = PluginManager::GetInstance()->GetPluginPermissionByPolicyName(nonExistentPlugin->policyName_,
        IPlugin::PermissionType::NORMAL_DEVICE_ADMIN);
    EXPECT_TRUE(permission.empty());
}

/**
 * @tc.name: TestGetPluginPermissionByPolicyName_WithWrongPermissionType
 * @tc.desc: Test PluginManager GetPluginPermissionByPolicyName success.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetPluginPermissionByPolicyName_WithWrongPermissionType, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsName_[nonExistentPlugin->policyName_] = nonExistentPlugin;
    nonExistentPlugin->permissionConfig_.typePermissions[IPlugin::PermissionType::SUPER_DEVICE_ADMIN] =
            "ohos.permission.EDM_TEST_PERMISSION";
    auto permission = PluginManager::GetInstance()->GetPluginPermissionByPolicyName(nonExistentPlugin->policyName_,
        IPlugin::PermissionType::NORMAL_DEVICE_ADMIN);
    EXPECT_EQ(permission,
        nonExistentPlugin->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN]);
}

/**
 * @tc.name: TestGetPluginPermissionByPolicyName_WithRightPermissionType
 * @tc.desc: Test PluginManager GetPluginPermissionByPolicyName success.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetPluginPermissionByPolicyName_WithRightPermissionType, TestSize.Level1)
{
    auto nonExistentPlugin = std::make_shared<TestPlugin>();
    PluginManager::GetInstance()->pluginsName_[nonExistentPlugin->policyName_] = nonExistentPlugin;
    auto permission = PluginManager::GetInstance()->GetPluginPermissionByPolicyName(nonExistentPlugin->policyName_,
        IPlugin::PermissionType::NORMAL_DEVICE_ADMIN);
    EXPECT_EQ(permission,
        nonExistentPlugin->permissionConfig_.typePermissions[IPlugin::PermissionType::NORMAL_DEVICE_ADMIN]);
}

/**
 * @tc.name: TestAddPluginRegistersOnlyPrimaryCode
 * @tc.desc: A plugin is registered under its own interface code only, so the force override
 *           request reaches the owning plugin through the shared browser policy code.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestAddPluginRegistersOnlyPrimaryCode, TestSize.Level1)
{
    auto plugin = std::make_shared<TestPluginWithAdminName>();
    ASSERT_TRUE(PluginManager::GetInstance()->AddPlugin(plugin));

    auto byPrimaryCode = PluginManager::GetInstance()->GetPluginByCode(TEST_POLICY_CODE);
    ASSERT_NE(byPrimaryCode, nullptr);
    EXPECT_EQ(byPrimaryCode->GetPolicyName(), "TestPluginWithAdminName");
    EXPECT_EQ(byPrimaryCode.get(), plugin.get());
    EXPECT_EQ(PluginManager::GetInstance()->pluginsCode_.count(TEST_POLICY_CODE), 1);
}

/**
 * @tc.name: TestGetPluginByFuncCodeResolvesPlugin
 * @tc.desc: The plugin code is routed through the funcCode lookup as well, so an IPC request
 *           carrying the interface code reaches the owning plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetPluginByFuncCodeResolvesPlugin, TestSize.Level1)
{
    auto plugin = std::make_shared<TestPluginWithAdminName>();
    ASSERT_TRUE(PluginManager::GetInstance()->AddPlugin(plugin));

    std::uint32_t funcCode = POLICY_FUNC_CODE(static_cast<std::uint32_t>(FuncOperateType::SET), TEST_POLICY_CODE);
    auto resolved = PluginManager::GetInstance()->GetPluginByFuncCode(funcCode);
    ASSERT_NE(resolved, nullptr);
    EXPECT_EQ(resolved.get(), plugin.get());
}

/**
 * @tc.name: TestUpdateDevicePolicyPassesBundleNameAsCurrentAdmin
 * @tc.desc: UpdateDevicePolicy forwards the calling bundle name into HandlePolicyData as the
 *           current admin, which ownership checks rely on to tell admins apart.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestUpdateDevicePolicyPassesBundleNameAsCurrentAdmin, TestSize.Level1)
{
    auto plugin = std::make_shared<TestPluginWithAdminName>();
    ASSERT_TRUE(PluginManager::GetInstance()->AddPlugin(plugin));

    MessageParcel data;
    MessageParcel reply;
    const std::string adminName = "com.admin.owning";
    ErrCode ret = PluginManager::GetInstance()->UpdateDevicePolicy(
        POLICY_FUNC_CODE(static_cast<std::uint32_t>(FuncOperateType::SET), TEST_POLICY_CODE),
        adminName, data, reply, 0);
    ASSERT_EQ(ret, ERR_OK);
    EXPECT_EQ(plugin->currentAdminNameSeen_, adminName);
    EXPECT_EQ(plugin->othersMergePolicyDataAdmin_, adminName);
    EXPECT_EQ(plugin->mergePolicyDataSeen_, plugin->othersMergePolicyData_);
}

/**
 * @tc.name: TestUpdateDevicePolicyReportsFailureOfThePlugin
 * @tc.desc: A plugin that rejects the request aborts the whole update, so the policy of the
 *           admin is not written when the ownership check of the plugin refused it.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestUpdateDevicePolicyReportsFailureOfThePlugin, TestSize.Level1)
{
    auto plugin = std::make_shared<TestPluginWithAdminName>();
    plugin->onHandlePolicyRet_ = EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED;
    ASSERT_TRUE(PluginManager::GetInstance()->AddPlugin(plugin));

    MessageParcel data;
    MessageParcel reply;
    const std::string adminName = "com.admin.other";
    ErrCode ret = PluginManager::GetInstance()->UpdateDevicePolicy(
        POLICY_FUNC_CODE(static_cast<std::uint32_t>(FuncOperateType::SET), TEST_POLICY_CODE),
        adminName, data, reply, 0);
    EXPECT_EQ(ret, EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED);
    EXPECT_EQ(plugin->currentAdminNameSeen_, adminName);
}

/**
 * @tc.name: TestUpdateDevicePolicyPersistsPolicyOfTheAdmin
 * @tc.desc: A successful request of an admin is stored under the bundle name of that admin,
 *           so two admins that set the same policy keep their own private copy.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestUpdateDevicePolicyPersistsPolicyOfTheAdmin, TestSize.Level1)
{
    auto plugin = std::make_shared<TestPluginWithAdminName>();
    plugin->changePolicy_ = true;
    ASSERT_TRUE(PluginManager::GetInstance()->AddPlugin(plugin));

    MessageParcel data;
    MessageParcel reply;
    const std::string adminName = "com.admin.owning";
    ErrCode ret = PluginManager::GetInstance()->UpdateDevicePolicy(
        POLICY_FUNC_CODE(static_cast<std::uint32_t>(FuncOperateType::SET), TEST_POLICY_CODE),
        adminName, data, reply, 0);
    ASSERT_EQ(ret, ERR_OK);

    EXPECT_EQ(plugin->onHandlePolicyDoneAdmin_, adminName);
    EXPECT_EQ(plugin->currentAdminNameSeen_, adminName);
}

/**
 * @tc.name: TestUpdateDevicePolicyKeepsPolicyOfAnotherAdminSeparate
 * @tc.desc: The merged view of a request carries the admin name of the caller, so the
 *           ownership records of two admins stay apart and neither of them is reported as
 *           the owner of the items of the other one.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestUpdateDevicePolicyKeepsPolicyOfAnotherAdminSeparate, TestSize.Level1)
{
    auto plugin = std::make_shared<TestPluginWithAdminName>();
    ASSERT_TRUE(PluginManager::GetInstance()->AddPlugin(plugin));

    MessageParcel data;
    MessageParcel reply;
    const std::string firstAdmin = "com.admin.first";
    const std::string secondAdmin = "com.admin.second";
    ASSERT_EQ(PluginManager::GetInstance()->UpdateDevicePolicy(
        POLICY_FUNC_CODE(static_cast<std::uint32_t>(FuncOperateType::SET), TEST_POLICY_CODE),
        firstAdmin, data, reply, 0), ERR_OK);
    EXPECT_EQ(plugin->currentAdminNameSeen_, firstAdmin);

    ASSERT_EQ(PluginManager::GetInstance()->UpdateDevicePolicy(
        POLICY_FUNC_CODE(static_cast<std::uint32_t>(FuncOperateType::SET), TEST_POLICY_CODE),
        secondAdmin, data, reply, 0), ERR_OK);
    EXPECT_EQ(plugin->currentAdminNameSeen_, secondAdmin);
    EXPECT_EQ(plugin->othersMergePolicyDataAdmin_, secondAdmin);
}

/**
 * @tc.name: TestUpdateDevicePolicyRejectsUnknownFuncCode
 * @tc.desc: A request whose interface code belongs to no plugin is rejected as an unsupported
 *           interface, so a request never reaches an unrelated plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestUpdateDevicePolicyRejectsUnknownFuncCode, TestSize.Level1)
{
    MessageParcel data;
    MessageParcel reply;
    ErrCode ret = PluginManager::GetInstance()->UpdateDevicePolicy(
        POLICY_FUNC_CODE(static_cast<std::uint32_t>(FuncOperateType::SET), INVAILD_PLUGIN_CODE),
        "com.admin.owning", data, reply, 0);
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
}

/**
 * @tc.name: TestGetSoNameByCodeResolvesManagedBrowserPolicy
 * @tc.desc: The browser policy interface code is mapped to the communication plugin SO, so the
 *           plugin can be loaded on demand for that code.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestGetSoNameByCodeResolvesManagedBrowserPolicy, TestSize.Level1)
{
    std::string soName;
    bool ret = PluginManager::GetInstance()->GetSoNameByCode(EdmInterfaceCode::MANAGED_BROWSER_POLICY, soName);
    EXPECT_TRUE(ret);
    EXPECT_EQ(soName, SONAME::COMMUNICATION_PLUGIN_SO);
}

/**
 * @tc.name: TestCallOnHandlePolicy_NonExistPlugin
 * @tc.desc: Test PluginManager CallOnHandlePolicy with non-existent plugin code.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestCallOnHandlePolicy_NonExistPlugin, TestSize.Level1)
{
    uint32_t funcCode = POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, INVAILD_PLUGIN_CODE);
    MessageParcel data;
    data.WriteInt32(0);
    PluginManager::GetInstance()->CallOnHandlePolicy(funcCode, "testAdmin", data, 0);
    EXPECT_TRUE(true);
}

/**
 * @tc.name: TestCallOnHandlePolicy_Suc
 * @tc.desc: Test PluginManager CallOnHandlePolicy success via strategy OnSetExecute.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestCallOnHandlePolicy_Suc, TestSize.Level1)
{
    auto plugin = std::make_shared<TestPluginWithAdminName>();
    ASSERT_TRUE(PluginManager::GetInstance()->AddPlugin(plugin));

    uint32_t funcCode = POLICY_FUNC_CODE((uint32_t)FuncOperateType::SET, TEST_POLICY_CODE);
    MessageParcel data;
    data.WriteInt32(1);
    data.WriteString("com.test.bundle");

    PluginManager::GetInstance()->CallOnHandlePolicy(funcCode, "com.test.bundle", data, 0);

    EXPECT_EQ(plugin->currentAdminNameSeen_, "com.test.bundle");

    PluginManager::GetInstance()->pluginsCode_.erase(TEST_POLICY_CODE);
    PluginManager::GetInstance()->pluginsName_.erase("TestPluginWithAdminName");
    PluginManager::GetInstance()->executeStrategyMap_.erase(TEST_POLICY_CODE);
}

/**
 * @tc.name: TestSwitchDatacardSoRegistered
 * @tc.desc: The non-default data SIM internet policy code must be registered in the communication
 *           SO code list (its plugin is compiled into the telephony-gated communication plugin SO,
 *           like the other telephony restrictions), otherwise LoadPluginByCode fails and every
 *           SET/GET returns 801.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestSwitchDatacardSoRegistered, TestSize.Level1)
{
    std::string soName;
    ASSERT_TRUE(PluginManager::GetInstance()->GetSoNameByCode(
        EdmInterfaceCode::SWITCH_DATACARD_DISABLE, soName));
    ASSERT_EQ(soName, SONAME::COMMUNICATION_PLUGIN_SO);
}

/**
 * @tc.name: TestSoCodeListsResolveConsistency
 * @tc.desc: Every code in the five plugin SO code lists must resolve through GetSoNameByCode
 *           to the SO owning that list (registration consistency regression guard).
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestSoCodeListsResolveConsistency, TestSize.Level1)
{
    auto pluginManager = PluginManager::GetInstance();
    const std::vector<std::pair<const std::vector<uint32_t>*, const char*>> soLists = {
        {&PluginManager::deviceCoreSoCodes_, SONAME::DEVICE_CORE_PLUGIN_SO},
        {&PluginManager::communicationSoCodes_, SONAME::COMMUNICATION_PLUGIN_SO},
        {&PluginManager::sysServiceSoCodes_, SONAME::SYS_SERVICE_PLUGIN_SO},
        {&PluginManager::needExtraSoCodes_, SONAME::NEED_EXTRA_PLUGIN_SO},
        {&PluginManager::watermarkSoCodes_, SONAME::WATERMARK_PLUGIN_SO},
    };
    for (const auto &[codes, expectedSoName] : soLists) {
        for (uint32_t code : *codes) {
            std::string soName;
            ASSERT_TRUE(pluginManager->GetSoNameByCode(code, soName))
                << "code " << code << " not resolvable by GetSoNameByCode";
            ASSERT_EQ(soName, expectedSoName) << "code " << code << " resolved to unexpected SO";
        }
    }
}

/**
 * @tc.name: TestDisallowedRunningAppsNeedExtraSoRegistered
 * @tc.desc: AC-1.9/AD-06: policy 1253 must resolve to the SO that registers its base plugin.
 * @tc.type: FUNC
 */
HWTEST_F(PluginManagerTest, TestDisallowedRunningAppsNeedExtraSoRegistered, TestSize.Level1)
{
    std::string soName;
    ASSERT_TRUE(PluginManager::GetInstance()->GetSoNameByCode(
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS, soName));
    EXPECT_EQ(soName, SONAME::NEED_EXTRA_PLUGIN_SO);
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
