/*
 * Copyright (c) 2025-2025 Huawei Device Co., Ltd.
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
#include <vector>

#define private public
#include "ability_controller.h"
#include "i_edm_connection_callback.h"
#include "iremote_stub.h"
#undef private
#include "app_service_extension_controller.h"
#include "edm_bundle_manager_impl_mock.h"
#include "edm_errors.h"
#include "ui_ability_controller.h"
 
using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
constexpr int32_t TEST_USER_ID = 100;
const std::string CALLER_BUNDLE_NAME = "com.edm.callertest";
const std::string BUNDLE_NAME = "com.edm.test";
const std::string UI_ABILITY_NAME = "com.edm.test.MainAbility";
const std::string APP_SERVICE_EXTENSION_NAME = "com.edm.test.AppServiceExtension";
const std::string NOT_EXIST_ABILITY_NAME = "com.edm.test.NotExistAbility";
const std::string TEST_PERMISSION = "ohos.permission.test";

class TestCallback : public IRemoteStub<IEdmConnectionCallback> {
public:
    void OnConnect(const AppExecFwk::ElementName &element, const sptr<IRemoteObject> &remote) override {}
    void OnDisconnect(const AppExecFwk::ElementName &element) override {}
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
        MessageOption &option) override { return ERR_OK; }
};

class AbilityControllerTest : public testing::Test {
};

/**
 * @tc.name: StartAbilityByAdminWithDafultController
 * @tc.desc: Test AbilityControllerTest::StartAbilityByAdmin function.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, StartAbilityByAdminWithDafultController, TestSize.Level1)
{
    AAFwk::Want uiWant;
    uiWant.SetElementName(BUNDLE_NAME, NOT_EXIST_ABILITY_NAME);

    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<AbilityController>(abilityInfo);
    auto ret = controller->StartAbilityByAdmin(uiWant, TEST_USER_ID);
    ASSERT_TRUE(ret != ERR_OK);
}

/**
 * @tc.name: StartAbilityByAdminToUIAbility
 * @tc.desc: Test AbilityControllerTest::StartAbilityByAdmin function.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, StartAbilityByAdminToUIAbility, TestSize.Level1)
{
    AAFwk::Want uiWant;
    uiWant.SetElementName(BUNDLE_NAME, NOT_EXIST_ABILITY_NAME);

    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<UIAbilityController>(abilityInfo);
    auto ret = controller->StartAbilityByAdmin(uiWant, TEST_USER_ID);
    ASSERT_TRUE(ret != ERR_OK);
}

/**
 * @tc.name: StartAbilityByAdminToAppService
 * @tc.desc: Test AbilityControllerTest::StartAbilityByAdmin function.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, StartAbilityByAdminToAppService, TestSize.Level1)
{
    AAFwk::Want want;
    want.SetElementName(BUNDLE_NAME, NOT_EXIST_ABILITY_NAME);

    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<AppServiceExtensionController>(abilityInfo);
    auto ret = controller->StartAbilityByAdmin(want, TEST_USER_ID);
    ASSERT_TRUE(ret != ERR_OK);
}

/**
 * @tc.name: VerifyPermissionFail
 * @tc.desc: Test AbilityControllerTest::VerifyPermission function.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, VerifyPermissionFail, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    abilityInfo.visible = true;
    abilityInfo.permissions = {TEST_PERMISSION};
    auto controller = std::make_shared<UIAbilityController>(abilityInfo);
    bool ret = controller->VerifyPermission(CALLER_BUNDLE_NAME);
    ASSERT_FALSE(ret);
}

/**
 * @tc.name: VerifyPermissionSuccess
 * @tc.desc: Test AbilityControllerTest::VerifyPermission function.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, VerifyPermissionSuccess, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<UIAbilityController>(abilityInfo);
    bool ret = controller->VerifyPermission(BUNDLE_NAME);
    ASSERT_TRUE(ret);
}

/**
 * @tc.name: BaseVerifyConnectPermission_ReturnsInvalidType
 * @tc.desc: Test base AbilityController::VerifyConnectPermission returns INVALID_TYPE.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, BaseVerifyConnectPermission_ReturnsInvalidType, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<AbilityController>(abilityInfo);
    auto ret = controller->VerifyConnectPermission(CALLER_BUNDLE_NAME);
    EXPECT_EQ(ret, EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_INVALID_TYPE);
}

/**
 * @tc.name: BaseConnectAbility_ReturnsError
 * @tc.desc: Test base AbilityController::ConnectAbility returns error.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, BaseConnectAbility_ReturnsError, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<AbilityController>(abilityInfo);
    AAFwk::Want want;
    sptr<TestCallback> callback = new TestCallback();
    int32_t connectionId = -1;
    auto ret = controller->ConnectAbility(want, TEST_USER_ID, callback, BUNDLE_NAME, connectionId);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.name: BaseDisconnectAbility_ReturnsError
 * @tc.desc: Test base AbilityController::DisconnectAbility returns error.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, BaseDisconnectAbility_ReturnsError, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<AbilityController>(abilityInfo);
    auto ret = controller->DisconnectAbility(99999);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.name: BaseVerifyPermission_ReturnsTrue
 * @tc.desc: Test base AbilityController::VerifyPermission returns true by default.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, BaseVerifyPermission_ReturnsTrue, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<AbilityController>(abilityInfo);
    bool ret = controller->VerifyPermission(CALLER_BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: AppServiceVerifyPermission_SameBundle_ReturnsTrue
 * @tc.desc: Test AppServiceExtensionController::VerifyPermission same bundle returns true.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, AppServiceVerifyPermission_SameBundle_ReturnsTrue, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<AppServiceExtensionController>(abilityInfo);
    bool ret = controller->VerifyPermission(BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: AppServiceVerifyPermission_DifferentBundleVisible_ReturnsTrue
 * @tc.desc: Test AppServiceExtensionController::VerifyPermission different bundle visible returns true.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, AppServiceVerifyPermission_DifferentBundleVisible_ReturnsTrue, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    abilityInfo.visible = true;
    auto controller = std::make_shared<AppServiceExtensionController>(abilityInfo);
    bool ret = controller->VerifyPermission(CALLER_BUNDLE_NAME);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: AppServiceVerifyPermission_DifferentBundleNotVisible_ReturnsFalse
 * @tc.desc: Test AppServiceExtensionController::VerifyPermission different bundle not visible returns false.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, AppServiceVerifyPermission_DifferentBundleNotVisible_ReturnsFalse, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    abilityInfo.visible = false;
    auto controller = std::make_shared<AppServiceExtensionController>(abilityInfo);
    bool ret = controller->VerifyPermission(CALLER_BUNDLE_NAME);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: AppServiceVerifyConnectPermission_SameBundle_ReturnsOK
 * @tc.desc: Test VerifyConnectPermission same bundle returns ERR_OK.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, AppServiceVerifyConnectPermission_SameBundle_ReturnsOK, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<AppServiceExtensionController>(abilityInfo);
    auto ret = controller->VerifyConnectPermission(BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: AppServiceVerifyConnectPermission_NotVisible_ReturnsNotVisible
 * @tc.desc: Test VerifyConnectPermission not visible returns NOT_VISIBLE.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, AppServiceVerifyConnectPermission_NotVisible_ReturnsNotVisible, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    abilityInfo.visible = false;
    auto controller = std::make_shared<AppServiceExtensionController>(abilityInfo);
    auto ret = controller->VerifyConnectPermission(CALLER_BUNDLE_NAME);
    EXPECT_EQ(ret, EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_NOT_VISIBLE);
}

/**
 * @tc.name: AppServiceVerifyConnectPermission_VisibleNoPermissions_ReturnsOK
 * @tc.desc: Test VerifyConnectPermission visible with no permissions returns ERR_OK.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, AppServiceVerifyConnectPermission_VisibleNoPermissions_ReturnsOK, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    abilityInfo.visible = true;
    abilityInfo.permissions.clear();
    auto controller = std::make_shared<AppServiceExtensionController>(abilityInfo);
    auto ret = controller->VerifyConnectPermission(CALLER_BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: AppServiceVerifyConnectPermission_VisibleWithPermissions_Denied
 * @tc.desc: Test VerifyConnectPermission visible with permissions not granted returns PERMISSION_DENIED.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, AppServiceVerifyConnectPermission_VisibleWithPermissions_Denied, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    abilityInfo.visible = true;
    abilityInfo.permissions = {TEST_PERMISSION};
    auto controller = std::make_shared<AppServiceExtensionController>(abilityInfo);
    auto ret = controller->VerifyConnectPermission(CALLER_BUNDLE_NAME);
    EXPECT_EQ(ret, EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_PERMISSION_DENIED);
}

/**
 * @tc.name: AppServiceConnectAbility_ReturnsError
 * @tc.desc: Test AppServiceExtensionController::ConnectAbility returns error (AAFwk not available).
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, AppServiceConnectAbility_ReturnsError, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<AppServiceExtensionController>(abilityInfo);
    AAFwk::Want want;
    want.SetElementName(BUNDLE_NAME, APP_SERVICE_EXTENSION_NAME);
    sptr<TestCallback> callback = new TestCallback();
    int32_t connectionId = -1;
    auto ret = controller->ConnectAbility(want, TEST_USER_ID, callback, BUNDLE_NAME, connectionId);
#ifdef FEATURE_PHONE_PAD_ONLY
    EXPECT_NE(ret, ERR_OK);
#else
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
#endif
}

/**
 * @tc.name: AppServiceDisconnectAbility_ReturnsConnectionNotExist
 * @tc.desc: Test AppServiceExtensionController::DisconnectAbility with non-existent connectionId.
 * @tc.type: FUNC
 */
HWTEST_F(AbilityControllerTest, AppServiceDisconnectAbility_ReturnsConnectionNotExist, TestSize.Level1)
{
    EdmAbilityInfo abilityInfo(BUNDLE_NAME);
    auto controller = std::make_shared<AppServiceExtensionController>(abilityInfo);
    auto ret = controller->DisconnectAbility(99999);
#ifdef FEATURE_PHONE_PAD_ONLY
    EXPECT_EQ(ret, EdmReturnErrCode::DISCONNECT_APP_SERVICE_EXTENSION_CONNECTION_NOT_EXIST);
#else
    EXPECT_EQ(ret, EdmReturnErrCode::INTERFACE_UNSUPPORTED);
#endif
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS