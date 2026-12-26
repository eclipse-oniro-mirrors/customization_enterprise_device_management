/*
 * Copyright (c) 2022-2023 Huawei Device Co., Ltd.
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
#include "admin_manager_test.h"
#include "policy_manager.h"
#include "user_policy_manager.h"
#undef private
#include <string>
#include <vector>

#include "admin_container.h"
#include "admin_manager.h"
#include "enable_source.h"
#include "iplugin.h"
#include "utils.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
constexpr int32_t TEST_USER_ID = 101;
constexpr int HUGE_ADMIN_SIZE = 100;

void AdminManagerTest::SetUp()
{
    adminMgr_ = AdminManager::GetInstance();
    adminMgr_->Init();
    adminMgr_->ClearAdmins();
}

void AdminManagerTest::TearDown()
{
    std::vector<std::shared_ptr<Admin>> userAdmin;
    adminMgr_->GetAdminByUserId(DEFAULT_USER_ID, userAdmin);
    for (const auto &admin : userAdmin) {
        adminMgr_->DeleteAdmin(admin->adminInfo_.packageName_, DEFAULT_USER_ID, admin->adminInfo_.adminType_);
    }
    adminMgr_->GetAdminByUserId(TEST_USER_ID, userAdmin);
    for (const auto &admin : userAdmin) {
        adminMgr_->DeleteAdmin(admin->adminInfo_.packageName_, TEST_USER_ID, admin->adminInfo_.adminType_);
    }
    adminMgr_->ClearAdmins();
}

/**
 * @tc.name: TestGetAdminByUserId
 * @tc.desc: Test AdminManager::GetAdminByUserId function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetAdminByUserId, TestSize.Level1)
{
    ErrCode res;
    std::vector<std::shared_ptr<Admin>> userAdmin;
    std::vector<std::string> permissions;
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);
    adminMgr_->GetAdminByUserId(DEFAULT_USER_ID, userAdmin);
    ASSERT_TRUE(userAdmin.size() == 1);

    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = "com.edm.test.demo1";
    adminInfo.permission_ = {"ohos.permission.EDM_TEST_PERMISSION", "ohos.permission.EDM_TEST_ENT_PERMISSION"};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    adminMgr_->GetAdminByUserId(DEFAULT_USER_ID, userAdmin);
    ASSERT_TRUE(userAdmin.size() == 2);
}

/**
 * @tc.name: TestGetAdminByPkgName
 * @tc.desc: Test AdminManager::GetAdminByPkgName function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetAdminByPkgName, TestSize.Level1)
{
    ErrCode res;
    std::vector<std::shared_ptr<Admin>> allAdmin;
    std::vector<std::string> permissions;
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = "com.edm.test.demo1";
    adminInfo.className_ = "testDemo";
    adminInfo.entInfo_.enterpriseName = "company";
    adminInfo.entInfo_.description = "technology company in wuhan";
    adminInfo.permission_ = {"ohos.permission.EDM_TEST_PERMISSION",
        "ohos.permission.EDM_TEST_ENT_PERMISSION"};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    std::shared_ptr<Admin> admin;
    admin = adminMgr_->GetAdminByPkgName("com.edm.test.demo", DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);

    admin = adminMgr_->GetAdminByPkgName("com.edm.test.demo1", DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);
}

/**
 * @tc.name: TestDeleteAdmin
 * @tc.desc: Test AdminManager::DeleteAdmin function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestDeleteAdmin, TestSize.Level1)
{
    ErrCode res;
    std::vector<std::shared_ptr<Admin>> userAdmin;
    std::vector<std::string> permissions;
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = "com.edm.test.demo1";
    adminInfo.permission_ = {"ohos.permission.EDM_TEST_PERMISSION",
        "ohos.permission.EDM_TEST_ENT_PERMISSION"};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    res = adminMgr_->DeleteAdmin("com.edm.test.demo", DEFAULT_USER_ID, AdminType::NORMAL);
    ASSERT_TRUE(res == ERR_OK);
    adminMgr_->GetAdminByUserId(DEFAULT_USER_ID, userAdmin);
    ASSERT_TRUE(userAdmin.size() == 1);

    res = adminMgr_->DeleteAdmin("com.edm.test.demo1", DEFAULT_USER_ID, AdminType::ENT);
    ASSERT_TRUE(res == ERR_OK);
    adminMgr_->GetAdminByUserId(DEFAULT_USER_ID, userAdmin);
    ASSERT_TRUE(userAdmin.empty());
}

/**
 * @tc.name: TestSetAdminValue
 * @tc.desc: Test AdminManager::SetAdminValue function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestSetAdminValue, TestSize.Level0)
{
    std::shared_ptr<Admin> admin;
    std::string bundleName = "com.edm.test.demo";
    ErrCode res;
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    std::vector<std::string> permissions;

    bundleName = bundleName + "1";
    permissions = {};
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);
    admin = adminMgr_->GetAdminByPkgName(adminInfo.packageName_, DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);

    adminInfo.packageName_ = bundleName + "2";
    adminInfo.permission_ = {"ohos.permission.EDM_TEST_ENT_PERMISSION"};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);
    admin = adminMgr_->GetAdminByPkgName(adminInfo.packageName_, DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);

    adminInfo.packageName_ = bundleName + "3";
    adminInfo.permission_ = {"ohos.permission.EDM_TEST_PERMISSION_FAIL",
        "ohos.permission.EDM_TEST_PERMISSION"};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);
    admin = adminMgr_->GetAdminByPkgName(adminInfo.packageName_, DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);

    adminInfo.packageName_ = bundleName + "4";
    adminInfo.permission_ = {"ohos.permission.EDM_TEST_PERMISSION"};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);
    admin = adminMgr_->GetAdminByPkgName(adminInfo.packageName_, DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);

    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = bundleName + "5";
    adminInfo.permission_ = {"ohos.permission.EDM_TEST_ENT_PERMISSION",
        "ohos.permission.EDM_TEST_PERMISSION"};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);
    admin = adminMgr_->GetAdminByPkgName(adminInfo.packageName_, DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);
}

/**
 * @tc.name: TestSetAdminValueHuge
 * @tc.desc: Test AdminManager::SetAdminValue function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestSetAdminValueHuge, TestSize.Level1)
{
    std::shared_ptr<Admin> admin;
    std::string bundleName = "com.edm.test.demo";
    ErrCode res;
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    std::vector<std::string> permissions;
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    for (int i = 0; i < HUGE_ADMIN_SIZE; ++i) {
        adminInfo.packageName_ = bundleName + std::to_string(i);
        adminInfo.permission_ = {"ohos.permission.EDM_TEST_PERMISSION"};
        res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
        ASSERT_TRUE(res == ERR_OK);
        admin = adminMgr_->GetAdminByPkgName(adminInfo.packageName_, DEFAULT_USER_ID);
        ASSERT_TRUE(admin != nullptr);
    }
    std::vector<std::shared_ptr<Admin>> userAdmin;
    adminMgr_->GetAdminByUserId(DEFAULT_USER_ID, userAdmin);
    ASSERT_TRUE(userAdmin.size() == HUGE_ADMIN_SIZE);
}

/**
 * @tc.name: TestUpdateAdmin
 * @tc.desc: Test AdminManager::UpdateAdmin function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestUpdateAdmin, TestSize.Level1)
{
    std::string bundleName = "com.edm.test.demo";

    ErrCode res;
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";

    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_PERMISSION_FAIL",
        "ohos.permission.EDM_TEST_ENT_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::ENT, .isDebug_ = false};
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    std::vector<std::shared_ptr<Admin>> userAdmin;
    adminMgr_->GetAdminByUserId(DEFAULT_USER_ID, userAdmin);
    ASSERT_TRUE(userAdmin.size() == 1);
    ASSERT_TRUE(userAdmin.at(0)->adminInfo_.permission_.size() == 2);

    permissions = {"ohos.permission.EDM_TEST_PERMISSION_FAIL", "ohos.permission.EDM_TEST_PERMISSION",
        "ohos.permission.EDM_TEST_ENT_PERMISSION"};
    AdminInfo updateAdminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::ENT, .isDebug_ = false};
    res = adminMgr_->UpdateAdmin(DEFAULT_USER_ID, updateAdminInfo,
        CLASS_NAME | ENTI_NFO | PERMISSION | ACCESSIBLE_POLICIES | RUNNING_MODE);
    ASSERT_TRUE(res == ERR_OK);
    adminMgr_->GetAdminByUserId(DEFAULT_USER_ID, userAdmin);
    ASSERT_TRUE(userAdmin.size() == 1);
    ASSERT_TRUE(userAdmin.at(0)->adminInfo_.permission_.size() == 3);
}

/**
 * @tc.name: TestIsSuperAdmin
 * @tc.desc: Test AdminManager::IsSuperAdmin function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestIsSuperAdmin, TestSize.Level1)
{
    std::string bundleName = "com.edm.test.demo";
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";

    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_ENT_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::ENT, .isDebug_ = false};
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(adminMgr_->IsSuperOrSubSuperAdmin(bundleName));
}

/**
 * @tc.name: TestIsByodAdmin001
 * @tc.desc: Test AdminManager::IsByodAdmin function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestIsByodAdmin001, TestSize.Level1)
{
    std::string bundleName = "com.edm.test.demo";
    ASSERT_TRUE(!adminMgr_->IsByodAdmin(bundleName, DEFAULT_USER_ID));
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";

    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_ENT_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::BYOD, .isDebug_ = false};
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(adminMgr_->IsByodAdmin(bundleName, DEFAULT_USER_ID));
}

/**
 * @tc.name: TestIsByodAdmin002
 * @tc.desc: Test AdminManager::IsByodAdmin admin is normal
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestIsByodAdmin002, TestSize.Level1)
{
    std::string bundleName = "com.edm.test.demo";
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";

    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_ENT_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(!adminMgr_->IsByodAdmin(bundleName, DEFAULT_USER_ID));
}

/**
 * @tc.name: TestIsSuperAdminExist
 * @tc.desc: Test AdminManager::IsSuperAdminExist function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestIsSuperAdminExist, TestSize.Level1)
{
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";

    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_ENT_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo",
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::ENT, .isDebug_ = false};
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    adminInfo.adminType_ = AdminType::NORMAL;
    adminInfo.permission_ = {"ohos.permission.EDM_TEST_PERMISSION"};
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(adminMgr_->IsSuperAdminExist());
}

/**
 * @tc.name: TestIsByodAdminExist
 * @tc.desc: Test AdminManager::IsByodAdminExist function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestIsByodAdminExist, TestSize.Level1)
{
    std::string bundleName = "com.edm.test.demo";
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    ASSERT_FALSE(adminMgr_->IsByodAdminExist());
    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_ENT_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = bundleName, .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::BYOD, .isDebug_ = false};
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    adminInfo.adminType_ = AdminType::NORMAL;
    adminInfo.permission_ = {"ohos.permission.EDM_TEST_PERMISSION"};
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(adminMgr_->IsByodAdminExist());
}

/**
 * @tc.name: TestGetAdminBySubscribeEvent
 * @tc.desc: Test AdminManager::GetAdminBySubscribeEvent function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetAdminBySubscribeEvent, TestSize.Level1)
{
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    adminInfo.packageName_ = "com.edm.test.demo1";
    adminInfo.className_ = "testDemo1";
    adminInfo.entInfo_.enterpriseName = "company1";
    adminInfo.entInfo_.description = "technology company in wuhan1";
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    adminInfo.packageName_ = "com.edm.test.demo2";
    adminInfo.className_ = "testDemo2";
    adminInfo.entInfo_.enterpriseName = "company2";
    adminInfo.entInfo_.description = "technology company in wuhan2";
    adminMgr_->SetAdminValue(TEST_USER_ID, adminInfo);

    const std::vector<uint32_t> events = {0, 1};
    adminMgr_->SaveSubscribeEvents(events, "com.edm.test.demo", DEFAULT_USER_ID);
    const std::vector<uint32_t> events1 = {1};
    adminMgr_->SaveSubscribeEvents(events1, "com.edm.test.demo2", TEST_USER_ID);

    std::unordered_map<int32_t, std::vector<std::shared_ptr<Admin>>> subscribeAdmins;
    adminMgr_->GetAdminBySubscribeEvent(ManagedEvent::BUNDLE_ADDED, subscribeAdmins);
    ASSERT_TRUE(subscribeAdmins[DEFAULT_USER_ID].size() == 1);
    ASSERT_TRUE(subscribeAdmins.find(TEST_USER_ID) == subscribeAdmins.end());
}

/**
 * @tc.name: TestSaveSubscribeEvents
 * @tc.desc: Test AdminManager::SaveSubscribeEvents function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestSaveSubscribeEvents, TestSize.Level1)
{
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    std::string bundleName = "com.edm.test.demo";
    AdminInfo adminInfo = {.packageName_ = bundleName, .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);

    std::shared_ptr<Admin> admin = adminMgr_->GetAdminByPkgName(bundleName, DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);
    std::vector<uint32_t> events = {0};
    adminMgr_->SaveSubscribeEvents(events, bundleName, DEFAULT_USER_ID);
    admin = adminMgr_->GetAdminByPkgName(bundleName, DEFAULT_USER_ID);
    ASSERT_TRUE(admin->adminInfo_.managedEvents_.size() == 1);
    events.push_back(1);
    adminMgr_->SaveSubscribeEvents(events, bundleName, DEFAULT_USER_ID);
    admin = adminMgr_->GetAdminByPkgName(bundleName, DEFAULT_USER_ID);
    ASSERT_TRUE(admin->adminInfo_.managedEvents_.size() > 1);
}

/**
 * @tc.name: TestRemoveSubscribeEvents
 * @tc.desc: Test AdminManager::RemoveSubscribeEvents function.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestRemoveSubscribeEvents, TestSize.Level1)
{
    std::string bundleName = "com.edm.test.demo";
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = bundleName, .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);

    std::shared_ptr<Admin> admin = adminMgr_->GetAdminByPkgName(bundleName, DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);

    std::vector<uint32_t> events = {0};
    adminMgr_->SaveSubscribeEvents(events, bundleName, DEFAULT_USER_ID);

    events = {1};
    adminMgr_->RemoveSubscribeEvents(events, bundleName, DEFAULT_USER_ID);
    admin = adminMgr_->GetAdminByPkgName(bundleName, DEFAULT_USER_ID);
    ASSERT_TRUE(admin->adminInfo_.managedEvents_.size() == 1);
    events.push_back(0);
    adminMgr_->RemoveSubscribeEvents(events, bundleName, DEFAULT_USER_ID);
    admin = adminMgr_->GetAdminByPkgName(bundleName, DEFAULT_USER_ID);
    ASSERT_TRUE(admin->adminInfo_.managedEvents_.empty());
}

/**
 * @tc.name: TestSaveAuthorizedAdmin
 * @tc.desc: Test AdminManager::SaveAuthorizedAdmin.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestSaveAuthorizedAdmin, TestSize.Level1)
{
    std::vector<std::shared_ptr<Admin>> allAdmin;
    std::string bundleName = "com.edm.test.demo";
    EntInfo entInfo("test", "this is test");
    std::vector<std::string> permissions{"ohos.permission.EDM_TEST_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = bundleName, .className_ = "testDemo",
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::ENT, .isDebug_ = false};
    ErrCode res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    std::string subBundleName = "com.edm.test.demo1";
    AdminInfo subSuperAdminInfo = {.packageName_ = subBundleName, .className_ = "testDemo",
        .parentAdminName_ = bundleName, .entInfo_ = entInfo, .permission_ = permissions,
        .adminType_ = AdminType::SUB_SUPER_ADMIN, .isDebug_ = true};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, subSuperAdminInfo);
    ASSERT_TRUE(res == ERR_OK);

    std::shared_ptr<Admin> admin;
    admin = adminMgr_->GetAdminByPkgName(subBundleName, DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);
    ASSERT_TRUE(admin->GetAdminType() == AdminType::SUB_SUPER_ADMIN);
    ASSERT_TRUE(admin->GetParentAdminName() == bundleName);

    res = adminMgr_->DeleteAdmin(bundleName, DEFAULT_USER_ID, AdminType::ENT);
    ASSERT_TRUE(res == ERR_OK);
    res = adminMgr_->DeleteAdmin(subBundleName, DEFAULT_USER_ID, AdminType::SUB_SUPER_ADMIN);
    ASSERT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestGetSubSuperAdminsBasic
 * @tc.desc: Test AdminManager::GetSubSuperAdmins.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetSubSuperAdminsBasic, TestSize.Level1)
{
    std::vector<std::shared_ptr<Admin>> subAdmins;
    adminMgr_->GetSubSuperAdmins(DEFAULT_USER_ID, subAdmins);
    EXPECT_EQ(subAdmins.size(), 0);
}

/**
 * @tc.name: TestGetSubSuperAdminsNoSubSuperAdmin
 * @tc.desc: Test AdminManager::GetSubSuperAdmins.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetSubSuperAdminsNoSubSuperAdmin, TestSize.Level1)
{
    EntInfo entInfo("test", "this is test");
    std::vector<std::string> permissions{"ohos.permission.EDM_TEST_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.demo", .className_ = "testDemo",
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::ENT, .isDebug_ = false};
    ErrCode res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    EXPECT_EQ(res, ERR_OK);
    std::vector<std::shared_ptr<Admin>> subAdmins;
    adminMgr_->GetSubSuperAdmins(DEFAULT_USER_ID, subAdmins);
    EXPECT_EQ(subAdmins.size(), 0);
}

/**
 * @tc.name: TestGetSubSuperAdminsWithSubSuperAdmin
 * @tc.desc: Test AdminManager::GetSubSuperAdmins.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetSubSuperAdminsWithSubSuperAdmin, TestSize.Level1)
{
    std::string bundleName = "com.edm.test.demo";
    EntInfo entInfo("test", "this is test");
    std::vector<std::string> permissions{"ohos.permission.EDM_TEST_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = bundleName, .className_ = "testDemo",
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::ENT, .isDebug_ = false};
    ErrCode res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    EXPECT_EQ(res, ERR_OK);

    std::string subBundleName = "com.edm.test.demo1";
    AdminInfo subSuperAdminInfo = {.packageName_ = subBundleName, .className_ = "testDemo",
        .parentAdminName_ = bundleName, .entInfo_ = entInfo, .permission_ = permissions,
        .adminType_ = AdminType::SUB_SUPER_ADMIN, .isDebug_ = false};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, subSuperAdminInfo);
    ASSERT_TRUE(res == ERR_OK);

    std::vector<std::shared_ptr<Admin>> subAdmins;
    adminMgr_->GetSubSuperAdmins(DEFAULT_USER_ID, subAdmins);
    EXPECT_EQ(subAdmins.size(), 1);
}

/**
 * @tc.name: TestGetSubSuperAdminsByParentName
 * @tc.desc: Test AdminManager::GetSubSuperAdminsByParentName.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetSubSuperAdminsByParentName, TestSize.Level1)
{
    std::vector<std::string> subAdminNames;
    ErrCode res = adminMgr_->GetSubSuperAdminsByParentName("com.edm.test.demo1", subAdminNames);
    ASSERT_TRUE(res == ERR_EDM_SUPER_ADMIN_NOT_FOUND);

    std::vector<std::shared_ptr<Admin>> allAdmin;
    std::string bundleName = "com.edm.test.demo";
    EntInfo entInfo("test", "this is test");
    std::vector<std::string> permissions{"ohos.permission.EDM_TEST_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = bundleName, .className_ = "testDemo",
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::ENT, .isDebug_ = false};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    adminMgr_->Dump();
    std::string subBundleName = "com.edm.test.demo1";
    AdminInfo subSuperAdminInfo = {.packageName_ = subBundleName, .className_ = "testDemo",
        .parentAdminName_ = bundleName, .entInfo_ = entInfo, .permission_ = permissions,
        .adminType_ = AdminType::SUB_SUPER_ADMIN, .isDebug_ = false};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, subSuperAdminInfo);
    ASSERT_TRUE(res == ERR_OK);

    res = adminMgr_->GetSubSuperAdminsByParentName("com.edm.test.demo2", subAdminNames);
    ASSERT_TRUE(res == ERR_OK);
    ASSERT_TRUE(subAdminNames.empty());

    res = adminMgr_->GetSubSuperAdminsByParentName(bundleName, subAdminNames);
    ASSERT_TRUE(res == ERR_OK);
    ASSERT_TRUE(std::find(subAdminNames.begin(), subAdminNames.end(), subBundleName) !=
        subAdminNames.end());
}

/**
 * @tc.name: TestGetAdmins
 * @tc.desc: Test AdminManager::TestGetAdmins.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetAdmins, TestSize.Level1)
{
    ErrCode res;
    std::vector<std::string> permissions;
    std::string bundleName = "com.edm.test.demo";
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = bundleName, .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    std::vector<std::shared_ptr<Admin>> userAdmins;
    adminMgr_->GetAdmins(userAdmins, TEST_USER_ID);
    int32_t sizeofAdmin = userAdmins.size();
    ASSERT_TRUE(sizeofAdmin == 1);
    std::shared_ptr<Admin> userAdmin = userAdmins[0];
    ASSERT_TRUE(userAdmin != nullptr);
    ASSERT_TRUE(userAdmin->adminInfo_.adminType_ == AdminType::NORMAL);
    userAdmins.clear();
    res = adminMgr_->DeleteAdmin(bundleName, DEFAULT_USER_ID, AdminType::NORMAL);
    ASSERT_TRUE(res == ERR_OK);

    adminInfo.adminType_ = AdminType::BYOD;
    adminInfo.packageName_ = "com.edm.test.demo1";
    adminInfo.permission_ = {"ohos.permission.EDM_TEST_PERMISSION", "ohos.permission.EDM_TEST_ENT_PERMISSION"};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);
    adminInfo.adminType_ = AdminType::ENT;
    adminInfo.packageName_ = "com.edm.test.demo2";
    adminInfo.permission_ = {"ohos.permission.EDM_TEST_PERMISSION", "ohos.permission.EDM_TEST_ENT_PERMISSION"};
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    adminMgr_->GetAdmins(userAdmins, DEFAULT_USER_ID);
    sizeofAdmin = userAdmins.size();
    ASSERT_TRUE(sizeofAdmin == 2);
    userAdmin = userAdmins[0];
    ASSERT_TRUE(userAdmin != nullptr);
    ASSERT_TRUE(userAdmin->adminInfo_.adminType_ == AdminType::BYOD);
    userAdmin = userAdmins[1];
    ASSERT_TRUE(userAdmin != nullptr);
    ASSERT_TRUE(userAdmin->adminInfo_.adminType_ == AdminType::ENT);
}

/**
 * @tc.name: TestGetAdminTypeByName
 * @tc.desc: Test AdminManager::TestGetAdminTypeByName.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetAdminTypeByName, TestSize.Level1)
{
    std::string bundleName = "com.edm.test.demo";
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    AdminInfo adminInfo = {.packageName_ = bundleName, .className_ = "testDemo", .entInfo_ = entInfo,
        .permission_ = permissions, .adminType_ = AdminType::NORMAL, .isDebug_ = false};
    ErrCode res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    EXPECT_EQ(res, ERR_OK);
    auto adminType = adminMgr_->GetAdminTypeByName("com.edm.test.error", DEFAULT_USER_ID);
    EXPECT_EQ(adminType, AdminType::UNKNOWN);
    adminType = IAdminManager::GetInstance()->GetAdminTypeByName(bundleName, DEFAULT_USER_ID);
    EXPECT_EQ(adminType, AdminType::NORMAL);
}

/**
 * @tc.name: TestGetDisallowedCrossAccountAdmins
 * @tc.desc: Test AdminManager::TestGetDisallowedCrossAccountAdmins.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetDisallowedCrossAccountAdmins, TestSize.Level1)
{
    ErrCode res;
    std::string byodBundleName = "com.edm.test.byod";
    AdminInfo sda = {.packageName_ = "com.edm.test.sda", .className_ = "testDemo", .adminType_ = AdminType::ENT};
    AdminInfo da = {.packageName_ = "com.edm.test.da", .className_ = "testDemo", .adminType_ = AdminType::NORMAL};
    AdminInfo subSda = {.packageName_ = "com.edm.test.subSda", .className_ = "testDemo",
        .adminType_ = AdminType::SUB_SUPER_ADMIN};
    AdminInfo va = {.packageName_ = "com.edm.test.va", .className_ = "testDemo",
        .adminType_ = AdminType::VIRTUAL_ADMIN};
    AdminInfo byod = {.packageName_ = byodBundleName, .className_ = "testDemo", .adminType_ = AdminType::BYOD};
    
    // 设置数据
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, sda);
    ASSERT_TRUE(res == ERR_OK);
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, da);
    ASSERT_TRUE(res == ERR_OK);
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, subSda);
    ASSERT_TRUE(res == ERR_OK);
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, va);
    ASSERT_TRUE(res == ERR_OK);
    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, byod);
    ASSERT_TRUE(res == ERR_OK);

    // 查询数据
    std::vector<std::string> bundleNames;
    bundleNames = adminMgr_->GetDisallowedCrossAccountAdmins(DEFAULT_USER_ID);
    ASSERT_TRUE(bundleNames.size() == 1);

    // 删除数据
    res = adminMgr_->DeleteAdmin(byodBundleName, DEFAULT_USER_ID, AdminType::BYOD);
    ASSERT_TRUE(res == ERR_OK);
    
    bundleNames= adminMgr_->GetDisallowedCrossAccountAdmins(DEFAULT_USER_ID);
    ASSERT_TRUE(bundleNames.size() == 0);
}

/**
 * @tc.name: TestSetAdminValueWithEnableSource
 * @tc.desc: Test AdminManager::SetAdminValue with enableSource field.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestSetAdminValueWithEnableSource, TestSize.Level1)
{
    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company";
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.enable_source", .className_ = "testDemo",
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::NORMAL,
        .isDebug_ = false, .enableSource_ = EnableSource::SELF};
    ErrCode res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    std::vector<std::shared_ptr<Admin>> userAdmins;
    adminMgr_->GetAdmins(userAdmins, DEFAULT_USER_ID);
    bool found = false;
    for (auto &admin : userAdmins) {
        if (admin->adminInfo_.packageName_ == "com.edm.test.enable_source") {
            EXPECT_TRUE(admin->adminInfo_.enableSource_ == EnableSource::SELF);
            found = true;
        }
    }
    ASSERT_TRUE(found);

    res = adminMgr_->DeleteAdmin("com.edm.test.enable_source", DEFAULT_USER_ID, AdminType::NORMAL);
    ASSERT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestUpdateAdminWithEnableSource
 * @tc.desc: Test AdminContainer::UpdateAdmin with ENABLE_SOURCE flag.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestUpdateAdminWithEnableSource, TestSize.Level1)
{
    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company";
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.update_source", .className_ = "testDemo",
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::NORMAL,
        .isDebug_ = false, .enableSource_ = EnableSource::DEPLOY};
    ErrCode res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    AdminInfo updateInfo;
    updateInfo.enableSource_ = EnableSource::SUPER_ADMIN;
    AdminContainer::GetInstance()->UpdateAdmin(DEFAULT_USER_ID, "com.edm.test.update_source",
        ENABLE_SOURCE, updateInfo);

    std::shared_ptr<Admin> admin = adminMgr_->GetAdminByPkgName("com.edm.test.update_source", DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);
    EXPECT_TRUE(admin->adminInfo_.enableSource_ == EnableSource::SUPER_ADMIN);

    res = adminMgr_->DeleteAdmin("com.edm.test.update_source", DEFAULT_USER_ID, AdminType::NORMAL);
    ASSERT_TRUE(res == ERR_OK);
}

/**
 * @tc.name: TestGetAdminByPkgNameReloadFromDatabase
 * @tc.desc: Issue #2020: when the startup database load fails, the in-memory admin cache is
 *           empty while the database still keeps the activated admin; querying the admin must
 *           fall back to reloading from the database instead of reporting the admin inactive.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetAdminByPkgNameReloadFromDatabase, TestSize.Level1)
{
    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.reload.demo", .className_ = "reloadDemo",
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::NORMAL,
        .isDebug_ = false};
    ErrCode res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    // Simulate the issue scenario: the service startup database load failed, so the in-memory
    // cache is empty while the database still keeps the activated admin.
    adminMgr_->ClearAdmins();

    std::shared_ptr<Admin> admin = adminMgr_->GetAdminByPkgName("com.edm.test.reload.demo", DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);
    EXPECT_TRUE(admin->adminInfo_.adminType_ == AdminType::NORMAL);
    EXPECT_TRUE(admin->adminInfo_.className_ == "reloadDemo");
}

/**
 * @tc.name: TestGetAdminByPkgNameNotActivatedAfterReload
 * @tc.desc: A package that is not activated in the database must still get nullptr after the
 *           fallback database reload, so the reload does not fabricate activation info.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetAdminByPkgNameNotActivatedAfterReload, TestSize.Level1)
{
    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.reload.demo", .className_ = "reloadDemo",
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::NORMAL,
        .isDebug_ = false};
    ErrCode res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    adminMgr_->ClearAdmins();

    std::shared_ptr<Admin> admin = adminMgr_->GetAdminByPkgName("com.edm.test.reload.never", DEFAULT_USER_ID);
    ASSERT_TRUE(admin == nullptr);
}

/**
 * @tc.name: TestSetAdminValueAfterMemoryLossNoDuplicate
 * @tc.desc: After the in-memory cache is lost, enabling the same admin again must take the
 *           update path (the fallback lookup finds the database row) instead of inserting a
 *           duplicate database row.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestSetAdminValueAfterMemoryLossNoDuplicate, TestSize.Level1)
{
    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.reload.demo", .className_ = "reloadDemo",
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::NORMAL,
        .isDebug_ = false};
    ErrCode res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    adminMgr_->ClearAdmins();

    res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    auto adminPoliciesStorageRdb = AdminPoliciesStorageRdb::GetInstance();
    ASSERT_TRUE(adminPoliciesStorageRdb != nullptr);
    auto allAdmins = adminPoliciesStorageRdb->QueryAllAdmin();
    ASSERT_TRUE(allAdmins.find(DEFAULT_USER_ID) != allAdmins.end());
    size_t count = 0;
    for (const auto &item : allAdmins[DEFAULT_USER_ID]) {
        if (item.packageName_ == "com.edm.test.reload.demo") {
            count++;
        }
    }
    EXPECT_TRUE(count == 1);
}

/**
 * @tc.name: TestGetAdminByPkgNameReloadPolicyRecovered
 * @tc.desc: Issue #2020: when the fallback reload recovers an activated admin from the
 *           database, the policy data loaded at the same failed startup must be reloaded too,
 *           so policy queries after recovery return the database value.
 * @tc.type: FUNC
 */
HWTEST_F(AdminManagerTest, TestGetAdminByPkgNameReloadPolicyRecovered, TestSize.Level1)
{
    std::vector<std::string> permissions = {"ohos.permission.EDM_TEST_PERMISSION"};
    EntInfo entInfo;
    entInfo.enterpriseName = "company";
    entInfo.description = "technology company in wuhan";
    AdminInfo adminInfo = {.packageName_ = "com.edm.test.reload.demo", .className_ = "reloadDemo",
        .entInfo_ = entInfo, .permission_ = permissions, .adminType_ = AdminType::NORMAL,
        .isDebug_ = false};
    ErrCode res = adminMgr_->SetAdminValue(DEFAULT_USER_ID, adminInfo);
    ASSERT_TRUE(res == ERR_OK);

    auto policyMgr = PolicyManager::GetInstance();
    ASSERT_TRUE(policyMgr != nullptr);
    ErrCode policyRes = policyMgr->SetPolicy("com.edm.test.reload.demo", "reload-test-policy",
        "reload-policy-value", "reload-policy-value", DEFAULT_USER_ID);
    ASSERT_TRUE(policyRes == ERR_OK);

    // Simulate the startup load failure: the admin cache is empty and the policy manager was
    // initialized while the database was unavailable, so its in-memory policies are empty too.
    adminMgr_->ClearAdmins();
    ASSERT_TRUE(policyMgr->defaultPolicyMgr_ != nullptr);
    policyMgr->defaultPolicyMgr_->adminPolicies_.clear();

    // The fallback must recover the admin and reload the policy data into memory.
    std::shared_ptr<Admin> admin = adminMgr_->GetAdminByPkgName("com.edm.test.reload.demo", DEFAULT_USER_ID);
    ASSERT_TRUE(admin != nullptr);

    std::string policyValue;
    ErrCode getRes = policyMgr->GetPolicy("com.edm.test.reload.demo", "reload-test-policy", policyValue,
        DEFAULT_USER_ID);
    ASSERT_TRUE(getRes == ERR_OK);
    EXPECT_TRUE(policyValue == "reload-policy-value");

    // Clean the policy rows written by this test: AdminManagerTest::TearDown only removes admin
    // rows, and leftover policy rows break the policy count assertions of later test modules.
    ErrCode cleanRes = policyMgr->SetPolicy("com.edm.test.reload.demo", "reload-test-policy", "", "",
        DEFAULT_USER_ID);
    ASSERT_TRUE(cleanRes == ERR_OK);
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
