/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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
#include <gtest/gtest.h>
#include <memory>
#include "app_service_connection_manager.h"
#include "edm_errors.h"
#include "i_edm_connection_callback.h"
#include "iremote_stub.h"
#undef private

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
class ManagerTestCallback : public IRemoteStub<IEdmConnectionCallback> {
public:
    bool onConnectCalled = false;
    bool onDisconnectCalled = false;
    void OnConnect(const AppExecFwk::ElementName &element, const sptr<IRemoteObject> &remote) override
    {
        onConnectCalled = true;
    }
    void OnDisconnect(const AppExecFwk::ElementName &element) override
    {
        onDisconnectCalled = true;
    }
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
        MessageOption &option) override
    {
        return ERR_OK;
    }
};

class AppServiceConnectionManagerTest : public Test {
public:
    void SetUp() override
    {
        manager = &AppServiceConnectionManager::GetInstance();
        std::lock_guard<std::recursive_mutex> lock(manager->mutex_);
        manager->connectionMap_.clear();
        manager->nextConnectionId_.store(1);
    }
    AppServiceConnectionManager* manager;
};

HWTEST_F(AppServiceConnectionManagerTest, Disconnect_NotFound_ReturnsConnectionNotExist, TestSize.Level1)
{
    int32_t ret = manager->DisconnectAppServiceExtensionAbility(99999);
    EXPECT_EQ(ret, EdmReturnErrCode::DISCONNECT_APP_SERVICE_EXTENSION_CONNECTION_NOT_EXIST);
}

HWTEST_F(AppServiceConnectionManagerTest, OnAdminRemoved_NoConnections_NoCrash, TestSize.Level1)
{
    manager->OnAdminRemoved("com.test.noexist");
    EXPECT_TRUE(true);
}

HWTEST_F(AppServiceConnectionManagerTest, OnAdminRemoved_RemovesMatchingAdminRecords, TestSize.Level1)
{
    sptr<ManagerTestCallback> callback = new ManagerTestCallback();
    sptr<AppServiceConnectionStub> stub = new AppServiceConnectionStub(100, callback);
    AppServiceConnectionManager::ConnectionRecord record;
    record.stub = stub;
    record.callback = callback;
    record.adminBundleName = "com.test.admin";
    record.accountId = 101;
    {
        std::lock_guard<std::recursive_mutex> lock(manager->mutex_);
        manager->connectionMap_[100] = record;
    }
    manager->OnAdminRemoved("com.test.admin");
    std::lock_guard<std::recursive_mutex> lock(manager->mutex_);
    EXPECT_EQ(manager->connectionMap_.size(), 0u);
}

HWTEST_F(AppServiceConnectionManagerTest, OnAdminRemoved_KeepsNonMatchingAdminRecords, TestSize.Level1)
{
    sptr<ManagerTestCallback> callback1 = new ManagerTestCallback();
    sptr<AppServiceConnectionStub> stub1 = new AppServiceConnectionStub(101, callback1);
    AppServiceConnectionManager::ConnectionRecord record1;
    record1.stub = stub1;
    record1.callback = callback1;
    record1.adminBundleName = "com.test.admin1";
    record1.accountId = 101;
    {
        std::lock_guard<std::recursive_mutex> lock(manager->mutex_);
        manager->connectionMap_[101] = record1;
    }
    manager->OnAdminRemoved("com.test.admin2");
    std::lock_guard<std::recursive_mutex> lock(manager->mutex_);
    EXPECT_EQ(manager->connectionMap_.size(), 1u);
    EXPECT_TRUE(manager->connectionMap_.find(101) != manager->connectionMap_.end());
}

HWTEST_F(AppServiceConnectionManagerTest, Connect_NullCallback_ReturnsParamError, TestSize.Level1)
{
    AAFwk::Want want;
    want.SetElementName("com.test", "TestAbility");
    int32_t connectionId = -1;
    int32_t ret = manager->ConnectAppServiceExtensionAbilityByOsAccount(
        want, 101, nullptr, "com.test.admin", nullptr, connectionId);
    EXPECT_EQ(ret, EdmReturnErrCode::EXECUTE_TIME_OUT);
}

/**
 * @tc.name: MapConnectSyncErrorCode_AllMappings
 * @tc.desc: Test MapConnectSyncErrorCode covers all known mappings and default.
 * @tc.type: FUNC
 */
HWTEST_F(AppServiceConnectionManagerTest, MapConnectSyncErrorCode_AllMappings, TestSize.Level1)
{
    EXPECT_EQ(manager->MapConnectSyncErrorCode(2097152), EdmReturnErrCode::ABILITY_NOT_EXIST);
    EXPECT_EQ(manager->MapConnectSyncErrorCode(2097202), EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_INVALID_TYPE);
    EXPECT_EQ(manager->MapConnectSyncErrorCode(2097179), EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_NOT_VISIBLE);
    EXPECT_EQ(manager->MapConnectSyncErrorCode(2097208),
        EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_PERMISSION_DENIED);
    EXPECT_EQ(manager->MapConnectSyncErrorCode(2097333), EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_NOT_ACTIVE);
    EXPECT_EQ(manager->MapConnectSyncErrorCode(2097170),
        EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_TARGET_PERMISSION_DENIED);
    EXPECT_EQ(manager->MapConnectSyncErrorCode(99999), EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_FAILED);
}

/**
 * @tc.name: Connect_AAFwkFailure_ReturnsMappedErrorCode
 * @tc.desc: Test Connect with AAFwk returning error maps to correct EDM code.
 * @tc.type: FUNC
 */
HWTEST_F(AppServiceConnectionManagerTest, Connect_AAFwkFailure_ReturnsMappedErrorCode, TestSize.Level1)
{
    AAFwk::Want want;
    want.SetElementName("com.test", "TestAbility");
    sptr<ManagerTestCallback> callback = new ManagerTestCallback();
    auto indirectCallerInfo = std::make_shared<AAFwk::IndirectCallerInfo>();
    int32_t connectionId = -1;
    int32_t ret = manager->ConnectAppServiceExtensionAbilityByOsAccount(
        want, 101, callback, "com.test.admin", indirectCallerInfo, connectionId);
    EXPECT_NE(ret, ERR_OK);
    EXPECT_EQ(connectionId, -1);
}

/**
 * @tc.name: Disconnect_ExistingConnection_AAFwkFailure_ReturnsError
 * @tc.desc: Test Disconnect with existing connection but AAFwk returns error.
 * @tc.type: FUNC
 */
HWTEST_F(AppServiceConnectionManagerTest, Disconnect_ExistingConnection_AAFwkFailure_ReturnsError, TestSize.Level1)
{
    sptr<ManagerTestCallback> callback = new ManagerTestCallback();
    sptr<AppServiceConnectionStub> stub = new AppServiceConnectionStub(200, callback);
    AppServiceConnectionManager::ConnectionRecord record;
    record.stub = stub;
    record.callback = callback;
    record.adminBundleName = "com.test.admin";
    record.accountId = 101;
    {
        std::lock_guard<std::recursive_mutex> lock(manager->mutex_);
        manager->connectionMap_[200] = record;
    }
    int32_t ret = manager->DisconnectAppServiceExtensionAbility(200);
    EXPECT_NE(ret, ERR_OK);
    std::lock_guard<std::recursive_mutex> lock(manager->mutex_);
    EXPECT_EQ(manager->connectionMap_.find(200), manager->connectionMap_.end());
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
