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

/*
 * TASK-7 卓易通应用安装黑白名单：服务级端到端与负例 UT。
 *
 * 覆盖层级说明（降级披露，详见 .superpowers/sdd/execution-plan/task-7-report.md）：
 *  - 查询链路（GET）为真实产品代码全链路：EnterpriseDeviceMgrAbility::GetDevicePolicyNew →
 *    PluginPolicyReader → PolicyQueryFactory/GenericPolicyQuery → IPolicyQuery::GetPolicyNew →
 *    PolicyManager(SELF=按 admin 作用域 / ALL=combined) → reply。仅外部依赖（bundle/osAccount/
 *    accessToken）用既有 mock 注入。
 *  - 写入链路（SET/REMOVE）在 UT 环境依赖 dlopen 加载 /system/lib64/edm_plugin 下的插件 SO 才能取到插件实例，
 *    测试机不保证可用；因此确定性用例用「产品同源基类 BasicArrayStringPlugin + ArrayStringSerializer +
 *    PolicyManager 落库」复现服务级语义（D-7-1），并另设 *ViaServiceChainTest 自适应用例：插件 SO
 *    可用时走真实 HandleDevicePolicyNew 全链路，不可用时 GTEST_SKIP 并标记为设备补验项（D-7-2）。
 *  - IPolicyQuery::GetPolicyNew 的 SELF 分支用真实 EdmBundleManagerImpl 解析调用方包名
 *    (ipolicy_query.cpp:135，不可注入 mock)：能解析时走完整 SELF 链路，否则在 PolicyManager 作用域
 *    层验证 SELF 语义并以 SELF 负例(9200001)覆盖分支（D-7-3）。
 */

#include <gtest/gtest.h>
#include <ipc_skeleton.h>
#include <message_parcel.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#define private public
#define protected public
#include "basic_array_string_plugin.h"
#include "disallowed_running_apps_install_recovery.h"
#include "edm_rdb_data_manager.h"
#include "enterprise_device_mgr_ability.h"
#include "ipolicy_query.h"
#include "permission_checker.h"
#include "plugin_manager.h"
#undef protected
#undef private

#include "admin_manager.h"
#include "array_string_serializer.h"
#include "bundle_constants.h"
#include "byod_admin.h"
#include "common_event_data.h"
#include "conflict_group_registry.h"
#include "delay_unload_manager.h"
#include "disallowed_running_apps_plugin.h"
#include "edm_access_token_manager_impl_mock.h"
#include "edm_app_manager_impl_mock.h"
#include "edm_bundle_manager_impl.h"
#include "edm_bundle_manager_impl_mock.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "edm_os_account_manager_impl_mock.h"
#include "edm_rdb_filed_const.h"
#include "enterprise_device_mgr_ability_mock.h"
#include "external_manager_factory_mock.h"
#include "func_code.h"
#include "iplugin.h"
#include "permission_checker_mock.h"
#include "policy_manager.h"
#include "policy_query_config_table.h"
#include "policy_query_factory.h"
#include "replace_execute_strategy.h"
#include "super_device_admin.h"
#include "utils.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
namespace {
const std::string E2E_ADMIN_A = "com.edm.test.virtual.e2e.a";
const std::string E2E_ADMIN_B = "com.edm.test.virtual.e2e.b";
const std::string E2E_ADMIN_BYOD = "com.edm.test.virtual.e2e.byod";
const std::string E2E_ADMIN_CLASS = "VirtualAppsE2EAdmin";
const std::string E2E_CALLER_NOT_ADMIN = "com.edm.test.virtual.e2e.notadmin";
const std::string E2E_APP_A = "com.edm.virtual.e2e.app.a";
const std::string E2E_APP_B = "com.edm.virtual.e2e.app.b";
const std::string E2E_APP_C = "com.edm.virtual.e2e.app.c";
const std::string E2E_APP_ABSENT = "com.edm.virtual.e2e.absent";
const std::string E2E_EMPTY_APP = "";
/* Review Focus 1：128 字节长包名与空串必须原样存储与回读（E-7 不校验包名合法性） */
const std::string E2E_LONG_APP = std::string(128, 'L');
const std::string E2E_BROKEN_POLICY_DATA = "not-a-json-array";
const std::string E2E_OVER_SIZE_PREFIX = "com.edm.test.virtual.over";
const std::string E2E_CONCURRENT_PREFIX = "com.edm.test.virtual.concurrent";
const std::string E2E_MANAGE_EDM_POLICY = EdmPermission::PERMISSION_MANAGE_EDM_POLICY;
const std::string E2E_VIRTUAL_PERMISSION = EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL;
constexpr int32_t E2E_USER_ID = EdmConstants::DEFAULT_USER_ID;
constexpr int32_t E2E_THREAD_NUM = 4;
constexpr int32_t E2E_THREAD_LOOP = 25;
/* 既有 config table ARRAY_STRING 条目，用作账号边界行为对照（Review Focus 3） */
constexpr uint32_t E2E_REFERENCE_CODE = EdmInterfaceCode::DISALLOWED_UNINSTALL_BUNDLES;

const std::vector<uint32_t> &VirtualPolicyCodes()
{
    static const std::vector<uint32_t> codes = {
        static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS),
        static_cast<uint32_t>(EdmInterfaceCode::ALLOWED_INSTALL_APPS)};
    return codes;
}

std::string PolicyNameOf(uint32_t code)
{
    if (code == static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS)) {
        return std::string(PolicyName::POLICY_DISALLOWED_INSTALL_APPS);
    }
    return std::string(PolicyName::POLICY_ALLOWED_INSTALL_APPS);
}

std::vector<std::string> SortedUnique(std::vector<std::string> apps)
{
    std::sort(apps.begin(), apps.end());
    apps.erase(std::unique(apps.begin(), apps.end()), apps.end());
    return apps;
}

std::vector<std::string> MakeApps(uint32_t count, const std::string &prefix)
{
    std::vector<std::string> apps;
    for (uint32_t i = 0; i < count; i++) {
        apps.push_back(prefix + std::to_string(i));
    }
    return apps;
}

std::string SerializeApps(const std::vector<std::string> &apps)
{
    std::string policyData;
    ArrayStringSerializer::GetInstance()->Serialize(apps, policyData);
    return policyData;
}

struct RunningAppsReplayCall {
    uint32_t funcCode = 0;
    int32_t userId = -1;
    bool readOk = false;
    std::vector<std::string> bundles;
    std::string inputPolicyData;
    std::string inputMergePolicyData;
    size_t remainingBytes = 0;
};

/*
 * 模拟厂商 REPLACE 扩展：通过真实的 ReplaceExecuteStrategy 被调用，记录入参并可注入成功、失败、
 * 返回成功但结果不含目标包、以及阻塞执行等行为。
 */
class RunningAppsExtensionSimulator : public IPlugin {
public:
    enum class ResultMode {
        SUCCESS,
        FAIL,
        SUCCESS_WITHOUT_BUNDLE,
    };

    RunningAppsExtensionSimulator()
    {
        SetPluginType(IPlugin::PluginType::EXTENSION);
        SetBasicPluginCode(EdmInterfaceCode::DISALLOWED_RUNNING_APPS);
    }

    void SetResultMode(ResultMode mode)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        mode_ = mode;
    }

    void BlockNextCall()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        blockNext_ = true;
        blocked_ = false;
        release_ = false;
    }

    bool WaitUntilBlocked(int timeoutMs = 5000)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        return blockedCv_.wait_for(lock, std::chrono::milliseconds(timeoutMs), [this]() { return blocked_; });
    }

    void ReleaseBlock()
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            release_ = true;
        }
        releaseCv_.notify_all();
    }

    std::vector<RunningAppsReplayCall> GetCalls()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return calls_;
    }

    size_t GetCallCount()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return calls_.size();
    }

    ErrCode OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data, MessageParcel &reply,
        HandlePolicyData &policyData, int32_t userId) override
    {
        (void)reply;
        RunningAppsReplayCall call;
        call.funcCode = funcCode;
        call.userId = userId;
        call.inputPolicyData = policyData.policyData;
        call.inputMergePolicyData = policyData.mergePolicyData;
        call.readOk = data.ReadStringVector(&call.bundles);
        call.remainingBytes = data.GetReadableBytes();
        ResultMode mode;
        ErrCode returnCode;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            calls_.push_back(call);
            if (blockNext_) {
                blockNext_ = false;
                blocked_ = true;
                blockedCv_.notify_all();
                releaseCv_.wait(lock, [this]() { return release_; });
            }
            mode = mode_;
            returnCode = returnCode_;
        }
        if (mode == ResultMode::SUCCESS) {
            std::vector<std::string> result;
            if (call.readOk) {
                result = SortedUnique(call.bundles);
            }
            if (!result.empty()) {
                std::string serialized = SerializeApps(result);
                policyData.policyData = serialized;
                policyData.mergePolicyData = serialized;
                policyData.isChanged = true;
            }
            return ERR_OK;
        }
        if (mode == ResultMode::SUCCESS_WITHOUT_BUNDLE) {
            std::string other = SerializeApps({std::string("com.edm.running.other")});
            policyData.policyData = other;
            policyData.mergePolicyData = other;
            policyData.isChanged = true;
            return ERR_OK;
        }
        return returnCode;
    }

private:
    std::mutex mutex_;
    std::condition_variable blockedCv_;
    std::condition_variable releaseCv_;
    std::vector<RunningAppsReplayCall> calls_;
    ResultMode mode_ = ResultMode::SUCCESS;
    ErrCode returnCode_ = ERR_EDM_HANDLE_POLICY_FAILED;
    bool blockNext_ = false;
    bool blocked_ = false;
    bool release_ = false;
};

class FailingWriteRdbStore : public NativeRdb::RdbStore {
public:
    enum class FailMode {
        ALL,
        COMBINED_ONLY,
    };

    explicit FailingWriteRdbStore(std::shared_ptr<NativeRdb::RdbStore> delegate,
        FailMode mode = FailMode::ALL)
        : delegate_(std::move(delegate)), mode_(mode)
    {}

    ~FailingWriteRdbStore() override = default;

    int InsertWithConflictResolution(int64_t &outRowId, const std::string &table,
        const Row &row, Resolution resolution) override
    {
        if (ShouldFail(table)) {
            (void)outRowId;
            (void)row;
            (void)resolution;
            writeAttempts_.fetch_add(1);
            return NativeRdb::E_ERROR;
        }
        return delegate_ == nullptr ? NativeRdb::E_ERROR :
            delegate_->InsertWithConflictResolution(outRowId, table, row, resolution);
    }

    int Update(int &changedRows, const Row &row,
        const NativeRdb::AbsRdbPredicates &predicates) override
    {
        if (ShouldFail(predicates.GetTableName())) {
            (void)changedRows;
            (void)row;
            writeAttempts_.fetch_add(1);
            return NativeRdb::E_ERROR;
        }
        return delegate_ == nullptr ? NativeRdb::E_ERROR : delegate_->Update(changedRows, row, predicates);
    }

    int Delete(int &deletedRows, const NativeRdb::AbsRdbPredicates &predicates) override
    {
        if (ShouldFail(predicates.GetTableName())) {
            (void)deletedRows;
            writeAttempts_.fetch_add(1);
            return NativeRdb::E_ERROR;
        }
        return delegate_ == nullptr ? NativeRdb::E_ERROR : delegate_->Delete(deletedRows, predicates);
    }

    int GetVersion(int &version) override
    {
        return delegate_ == nullptr ? NativeRdb::E_ERROR : delegate_->GetVersion(version);
    }

    int SetVersion(int version) override
    {
        (void)version;
        return NativeRdb::E_ERROR;
    }

    std::shared_ptr<NativeRdb::AbsSharedResultSet> Query(const NativeRdb::AbsRdbPredicates &predicates,
        const Fields &columns = {}) override
    {
        return delegate_ == nullptr ? nullptr : delegate_->Query(predicates, columns);
    }

    int GetWriteAttempts() const
    {
        return writeAttempts_.load();
    }

private:
    bool ShouldFail(const std::string &table) const
    {
        if (mode_ == FailMode::ALL) {
            return true;
        }
        return table == EdmRdbFiledConst::DEVICE_COMBINED_POLICIES_RDB_TABLE_NAME;
    }

    std::shared_ptr<NativeRdb::RdbStore> delegate_;
    FailMode mode_ = FailMode::ALL;
    std::atomic<int> writeAttempts_{0};
};

class ScopedRdbStoreReplace {
public:
    explicit ScopedRdbStoreReplace(std::shared_ptr<NativeRdb::RdbStore> store)
        : original_(EdmRdbDataManager::rdbStore_)
    {
        EdmRdbDataManager::rdbStore_ = std::move(store);
    }

    ~ScopedRdbStoreReplace()
    {
        EdmRdbDataManager::rdbStore_ = original_;
    }

private:
    std::shared_ptr<NativeRdb::RdbStore> original_;
};

EventFwk::CommonEventData MakeBundleAddedEvent(const std::string &elementBundle,
    const std::string &paramBundle, int32_t userId, bool includeUserId = true,
    int32_t appIndex = 0, bool includeAppIndex = false)
{
    AAFwk::Want want;
    if (!elementBundle.empty()) {
        want.SetElementName(elementBundle, "EdmRunningAppsTestAbility");
    }
    if (!paramBundle.empty()) {
        want.SetParam("bundleName", paramBundle);
    }
    if (includeUserId) {
        want.SetParam(AppExecFwk::Constants::USER_ID, userId);
    }
    if (includeAppIndex) {
        want.SetParam(AppExecFwk::Constants::APP_INDEX, appIndex);
    }
    EventFwk::CommonEventData data;
    data.SetWant(want);
    return data;
}

/*
 * 测试替身：直接复用产品同源基类 BasicArrayStringPlugin（含 maxListSize_/overMaxReturnErrCode_ 语义，
 * 与 DisallowedInstallAppsPlugin/AllowedInstallAppsPlugin::InitPlugin 一致），用于在 UT 环境确定性
 * 复现服务级名单合并/删减/超限拒绝逻辑。见文件头降级披露 D-7-1。
 */
class VirtualAppsListSimulator : public BasicArrayStringPlugin {
public:
    VirtualAppsListSimulator()
    {
        maxListSize_ = EdmConstants::APPID_MAX_SIZE;
        overMaxReturnErrCode_ = EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
    }
};
} // namespace

class VirtualAppsPolicyE2ETest : public testing::Test {
public:
    void SetUp() override;
    void TearDown() override;
    static void SetUpTestSuite();
    static void TearDownTestSuite();

protected:
    std::shared_ptr<Admin> MakeSuperAdmin(const std::string &packageName);
    std::shared_ptr<Admin> MakeByodAdmin(const std::string &packageName,
        const std::vector<std::string> &accessiblePolicies);
    void InsertAdmins(const std::vector<std::shared_ptr<Admin>> &admins);
    /* 服务级真实查询链路（GET），queryPolicy 字段可选写入以验证缺省语义 */
    ErrCode QueryViaService(uint32_t policyCode, int32_t queryPolicy, bool writeQueryPolicy,
        std::vector<std::string> &apps, int32_t userId = E2E_USER_ID);
    std::vector<std::string> ReadApps(const std::string &admin, const std::string &policyName,
        int32_t userId = E2E_USER_ID);
    std::string OthersMergePolicyData(const std::string &admin, const std::string &policyName,
        int32_t userId = E2E_USER_ID);
    ErrCode StoreApps(const std::string &admin, const std::string &policyName,
        const std::vector<std::string> &currentData, const std::vector<std::string> &mergeData,
        int32_t userId = E2E_USER_ID);
    ErrCode SimulateSet(const std::string &admin, uint32_t code, const std::vector<std::string> &input,
        int32_t userId = E2E_USER_ID);
    ErrCode SimulateRemove(const std::string &admin, uint32_t code, const std::vector<std::string> &input,
        int32_t userId = E2E_USER_ID);
    void SimulateAdminRemove(const std::string &admin, uint32_t code, int32_t userId = E2E_USER_ID);
    void ClearVirtualPolicies();
    void ExpectFirstQueryEmpty(uint32_t code);
    bool ResolveRealCallerBundle(std::string &bundleName);
    std::shared_ptr<IPlugin> GetVirtualPlugin(uint32_t code);

    sptr<EnterpriseDeviceMgrAbilityMock> edmMgr_ = nullptr;
    std::shared_ptr<EdmAppManagerImplMock> appMgrMock_ = nullptr;
    std::shared_ptr<EdmBundleManagerImplMock> bundleMgrMock_ = nullptr;
    std::shared_ptr<EdmOsAccountManagerImplMock> osAccountMgrMock_ = nullptr;
    std::shared_ptr<EdmAccessTokenManagerImplMock> accessTokenMgrMock_ = nullptr;
    std::shared_ptr<ExternalManagerFactoryMock> factoryMock_ = nullptr;
    std::shared_ptr<PermissionCheckerMock> permissionCheckerMock_ = nullptr;
    std::shared_ptr<PermissionChecker> savedPermissionChecker_ = nullptr;
    std::shared_ptr<PolicyManager> policyMgr_ = nullptr;
};

void VirtualAppsPolicyE2ETest::SetUpTestSuite()
{
    Utils::SetEdmInitialEnv();
}

void VirtualAppsPolicyE2ETest::TearDownTestSuite()
{
    Utils::ResetTokenTypeAndUid();
    ASSERT_TRUE(Utils::IsOriginalUTEnv());
}

void VirtualAppsPolicyE2ETest::SetUp()
{
    appMgrMock_ = std::make_shared<EdmAppManagerImplMock>();
    bundleMgrMock_ = std::make_shared<EdmBundleManagerImplMock>();
    osAccountMgrMock_ = std::make_shared<EdmOsAccountManagerImplMock>();
    accessTokenMgrMock_ = std::make_shared<EdmAccessTokenManagerImplMock>();
    factoryMock_ = std::make_shared<ExternalManagerFactoryMock>();
    permissionCheckerMock_ = std::make_shared<PermissionCheckerMock>();
    savedPermissionChecker_ = PermissionChecker::GetInstance();
    PermissionChecker::instance_ = permissionCheckerMock_;

    EXPECT_CALL(*permissionCheckerMock_, GetExternalManagerFactory).WillRepeatedly(Return(factoryMock_));
    EXPECT_CALL(*factoryMock_, CreateAppManager).WillRepeatedly(Return(appMgrMock_));
    EXPECT_CALL(*factoryMock_, CreateBundleManager).WillRepeatedly(Return(bundleMgrMock_));
    EXPECT_CALL(*factoryMock_, CreateOsAccountManager).WillRepeatedly(Return(osAccountMgrMock_));
    EXPECT_CALL(*factoryMock_, CreateAccessTokenManager).WillRepeatedly(Return(accessTokenMgrMock_));

    edmMgr_ = new (std::nothrow) EnterpriseDeviceMgrAbilityMock();
    ASSERT_NE(edmMgr_, nullptr);
    edmMgr_->adminMgr_ = AdminManager::GetInstance();
    edmMgr_->policyMgr_ = PolicyManager::GetInstance();
    EXPECT_CALL(*edmMgr_, GetExternalManagerFactory).WillRepeatedly(Return(factoryMock_));
    EXPECT_CALL(*edmMgr_, GetPermissionChecker).WillRepeatedly(Return(permissionCheckerMock_));

    std::vector<int32_t> activeIds = {E2E_USER_ID};
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists).WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, QueryActiveOsAccountIds).WillRepeatedly(DoAll(SetArgReferee<0>(activeIds),
        Return(ERR_OK)));
    EXPECT_CALL(*accessTokenMgrMock_, IsSystemAppCall).WillRepeatedly(Return(false));
    EXPECT_CALL(*accessTokenMgrMock_, IsNativeCall).WillRepeatedly(Return(false));
    EXPECT_CALL(*accessTokenMgrMock_, IsSystemAppOrNative).WillRepeatedly(Return(true));
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, _)).WillRepeatedly(Return(true));
    /* MANAGE_EDM_POLICY 不授予，避免 CheckHandleDevicePolicyNewPermission 走超级权限短路 */
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(E2E_MANAGE_EDM_POLICY)))
        .WillRepeatedly(Return(false));
    /* ALL 查询的调用方包名解析（PermissionChecker 侧走 mock 工厂） */
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(E2E_ADMIN_A), Return(ERR_OK)));

    policyMgr_ = PolicyManager::GetInstance();
    AdminManager::GetInstance()->ClearAdmins();
    ClearVirtualPolicies();
    InsertAdmins({MakeSuperAdmin(E2E_ADMIN_A), MakeSuperAdmin(E2E_ADMIN_B)});
}

void VirtualAppsPolicyE2ETest::TearDown()
{
    ClearVirtualPolicies();
    AdminManager::GetInstance()->ClearAdmins();
    DelayUnloadManager::GetInstance()->CancelDelayUnload();
    if (edmMgr_ != nullptr) {
        Mock::VerifyAndClearExpectations(edmMgr_.GetRefPtr());
        edmMgr_->policyMgr_ = PolicyManager::GetInstance();
        edmMgr_.clear();
    }
    Mock::VerifyAndClearExpectations(permissionCheckerMock_.get());
    Mock::VerifyAndClearExpectations(factoryMock_.get());
    Mock::VerifyAndClearExpectations(bundleMgrMock_.get());
    Mock::VerifyAndClearExpectations(appMgrMock_.get());
    Mock::VerifyAndClearExpectations(osAccountMgrMock_.get());
    Mock::VerifyAndClearExpectations(accessTokenMgrMock_.get());
    /* 还原全局 PermissionChecker，避免污染同一二进制内的其它套件 */
    PermissionChecker::instance_ = savedPermissionChecker_;
    savedPermissionChecker_ = nullptr;
    permissionCheckerMock_.reset();
    factoryMock_.reset();
    bundleMgrMock_.reset();
    appMgrMock_.reset();
    osAccountMgrMock_.reset();
    accessTokenMgrMock_.reset();
    policyMgr_ = nullptr;
}

std::shared_ptr<Admin> VirtualAppsPolicyE2ETest::MakeSuperAdmin(const std::string &packageName)
{
    AdminInfo adminInfo;
    adminInfo.packageName_ = packageName;
    adminInfo.className_ = E2E_ADMIN_CLASS;
    adminInfo.permission_ = {E2E_VIRTUAL_PERMISSION};
    adminInfo.adminType_ = AdminType::ENT;
    return std::make_shared<SuperDeviceAdmin>(adminInfo);
}

std::shared_ptr<Admin> VirtualAppsPolicyE2ETest::MakeByodAdmin(const std::string &packageName,
    const std::vector<std::string> &accessiblePolicies)
{
    AdminInfo adminInfo;
    adminInfo.packageName_ = packageName;
    adminInfo.className_ = E2E_ADMIN_CLASS;
    adminInfo.permission_ = {E2E_VIRTUAL_PERMISSION};
    adminInfo.accessiblePolicies_ = accessiblePolicies;
    adminInfo.adminType_ = AdminType::BYOD;
    auto admin = std::make_shared<ByodAdmin>(adminInfo);
    /* ByodAdmin currently installs its default policy list in the constructor; restore the test input. */
    admin->adminInfo_.accessiblePolicies_ = accessiblePolicies;
    return admin;
}

void VirtualAppsPolicyE2ETest::InsertAdmins(const std::vector<std::shared_ptr<Admin>> &admins)
{
    AdminManager::GetInstance()->InsertAdmins(E2E_USER_ID, admins);
}

ErrCode VirtualAppsPolicyE2ETest::QueryViaService(uint32_t policyCode, int32_t queryPolicy, bool writeQueryPolicy,
    std::vector<std::string> &apps, int32_t userId)
{
    MessageParcel data;
    MessageParcel reply;
    if (writeQueryPolicy) {
        data.WriteInt32(queryPolicy);
    }
    uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET), policyCode);
    ErrCode ret = edmMgr_->GetDevicePolicyNew(funcCode, data, reply, userId);
    if (FAILED(ret)) {
        return ret;
    }
    int32_t innerRet = static_cast<int32_t>(EdmReturnErrCode::EXECUTE_TIME_OUT);
    if (!reply.ReadInt32(innerRet)) {
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    if (FAILED(innerRet)) {
        return static_cast<ErrCode>(innerRet);
    }
    if (!reply.ReadStringVector(&apps)) {
        apps.clear();
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

std::vector<std::string> VirtualAppsPolicyE2ETest::ReadApps(const std::string &admin, const std::string &policyName,
    int32_t userId)
{
    std::string policyValue;
    std::vector<std::string> apps;
    if (SUCCEEDED(policyMgr_->GetPolicy(admin, policyName, policyValue, userId)) && !policyValue.empty()) {
        ArrayStringSerializer::GetInstance()->Deserialize(policyValue, apps);
    }
    return apps;
}

/* 与 IPluginTemplate::GetOthersMergePolicyData 同源：其余 admin 数据的并集，无其余 admin 时返回空串 */
std::string VirtualAppsPolicyE2ETest::OthersMergePolicyData(const std::string &admin, const std::string &policyName,
    int32_t userId)
{
    AdminValueItemsMap adminValues;
    policyMgr_->GetAdminByPolicyName(policyName, adminValues, userId);
    adminValues.erase(admin);
    if (adminValues.empty()) {
        return "";
    }
    std::vector<std::vector<std::string>> data;
    for (const auto &item : adminValues) {
        std::vector<std::string> itemData;
        if (!item.second.empty() &&
            ArrayStringSerializer::GetInstance()->Deserialize(item.second, itemData)) {
            data.push_back(itemData);
        }
    }
    if (data.empty()) {
        return "";
    }
    std::vector<std::string> result;
    if (!ArrayStringSerializer::GetInstance()->MergePolicy(data, result)) {
        return "";
    }
    return SerializeApps(result);
}

ErrCode VirtualAppsPolicyE2ETest::StoreApps(const std::string &admin, const std::string &policyName,
    const std::vector<std::string> &currentData, const std::vector<std::string> &mergeData, int32_t userId)
{
    /* 与 PluginManager::UpdateDevicePolicy 落库方式一致 */
    return policyMgr_->SetPolicy(admin, policyName, SerializeApps(currentData), SerializeApps(mergeData), userId);
}

ErrCode VirtualAppsPolicyE2ETest::SimulateSet(const std::string &admin, uint32_t code,
    const std::vector<std::string> &input, int32_t userId)
{
    std::string policyName = PolicyNameOf(code);
    /* ArrayStringSerializer::GetPolicy 会对入参排序去重 */
    std::vector<std::string> data = SortedUnique(input);
    if (data.empty()) {
        /* BasicArrayStringPlugin::OnBasicSetPolicy 空数组 no-op，不落库（AC-1.5/E-2） */
        return ERR_OK;
    }
    std::vector<std::string> currentData = ReadApps(admin, policyName, userId);
    std::vector<std::string> mergeData;
    std::string othersMerge = OthersMergePolicyData(admin, policyName, userId);
    if (!othersMerge.empty()) {
        ArrayStringSerializer::GetInstance()->Deserialize(othersMerge, mergeData);
    }
    VirtualAppsListSimulator simulator;
    ErrCode ret = simulator.OnBasicSetPolicy(data, currentData, mergeData, userId);
    if (FAILED(ret)) {
        return ret;
    }
    return StoreApps(admin, policyName, currentData, mergeData, userId);
}

ErrCode VirtualAppsPolicyE2ETest::SimulateRemove(const std::string &admin, uint32_t code,
    const std::vector<std::string> &input, int32_t userId)
{
    std::string policyName = PolicyNameOf(code);
    std::vector<std::string> data = SortedUnique(input);
    if (data.empty()) {
        return ERR_OK;
    }
    std::vector<std::string> currentData = ReadApps(admin, policyName, userId);
    std::vector<std::string> mergeData;
    std::string othersMerge = OthersMergePolicyData(admin, policyName, userId);
    if (!othersMerge.empty()) {
        ArrayStringSerializer::GetInstance()->Deserialize(othersMerge, mergeData);
    }
    VirtualAppsListSimulator simulator;
    ErrCode ret = simulator.OnBasicRemovePolicy(data, currentData, mergeData, userId);
    if (FAILED(ret)) {
        return ret;
    }
    return StoreApps(admin, policyName, currentData, mergeData, userId);
}

/* 与 PluginManager::RemoveAdminItem 同源的收敛逻辑：combined 收敛为其余 admin 并集，本 admin 行删除 */
void VirtualAppsPolicyE2ETest::SimulateAdminRemove(const std::string &admin, uint32_t code, int32_t userId)
{
    std::string policyName = PolicyNameOf(code);
    std::string mergedPolicyData = OthersMergePolicyData(admin, policyName, userId);
    AdminValueItemsMap adminValues;
    ErrCode ret = policyMgr_->GetAdminByPolicyName(policyName, adminValues, userId);
    if ((ret == ERR_EDM_POLICY_NOT_FOUND) || adminValues.empty()) {
        policyMgr_->SetPolicy("", policyName, "", "", userId);
    } else {
        policyMgr_->SetPolicy(admin, policyName, "", mergedPolicyData, userId);
    }
}

void VirtualAppsPolicyE2ETest::ClearVirtualPolicies()
{
    std::vector<std::string> admins = {E2E_ADMIN_A, E2E_ADMIN_B, E2E_ADMIN_BYOD, E2E_CALLER_NOT_ADMIN};
    for (uint32_t code : VirtualPolicyCodes()) {
        std::string policyName = PolicyNameOf(code);
        for (const auto &admin : admins) {
            policyMgr_->SetPolicy(admin, policyName, "", "", E2E_USER_ID);
        }
        for (int32_t i = 0; i < E2E_THREAD_NUM; i++) {
            policyMgr_->SetPolicy(E2E_ADMIN_A + std::to_string(i), policyName, "", "", E2E_USER_ID);
        }
        policyMgr_->SetPolicy("", policyName, "", "", E2E_USER_ID);
    }
}

void VirtualAppsPolicyE2ETest::ExpectFirstQueryEmpty(uint32_t code)
{
    std::vector<std::string> apps;
    ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
    ASSERT_TRUE(apps.empty());
    ASSERT_TRUE(ReadApps(E2E_ADMIN_A, PolicyNameOf(code)).empty());
}

bool VirtualAppsPolicyE2ETest::ResolveRealCallerBundle(std::string &bundleName)
{
    /* IPolicyQuery::GetPolicyNew 的 SELF 分支直接构造真实 EdmBundleManagerImpl，不可注入 mock */
    EdmBundleManagerImpl bundleMgr;
    if (bundleMgr.GetNameForUid(IPCSkeleton::GetCallingUid(), bundleName) != ERR_OK) {
        return false;
    }
    return !bundleName.empty();
}

std::shared_ptr<IPlugin> VirtualAppsPolicyE2ETest::GetVirtualPlugin(uint32_t code)
{
    uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET), code);
    return PluginManager::GetInstance()->GetPluginByFuncCode(funcCode);
}

/**
 * @tc.name: SelfAllDefaultQueryTest
 * @tc.desc: AC-3.1/AC-3.2/AC-3.3(E-8)：双 admin 对同一 userId 写不同名单，ALL 走真实服务链路返回合并去重
 *           结果；SELF 仅返回调用 admin 自身数据；缺省 queryPolicy 与 SELF 等价。
 *           降级披露 D-7-3：SELF 分支的调用方包名由真实 EdmBundleManagerImpl 解析（ipolicy_query.cpp:135），
 *           可解析时走完整 SELF 链路；UT 环境不可解析时 SELF 语义在 PolicyManager 作用域 + GenericPolicyQuery
 *           层验证，并以 SELF 全链路负例(9200001)覆盖分支入口。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, SelfAllDefaultQueryTest, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        std::string policyName = PolicyNameOf(code);
        ExpectFirstQueryEmpty(code);

        ASSERT_EQ(SimulateSet(E2E_ADMIN_A, code, {E2E_APP_A, E2E_APP_B}), ERR_OK);
        ASSERT_EQ(SimulateSet(E2E_ADMIN_B, code, {E2E_APP_B, E2E_APP_C}), ERR_OK);

        /* AC-3.2：ALL 合并去重（真实服务链路） */
        std::vector<std::string> allApps;
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, allApps), ERR_OK);
        EXPECT_EQ(SortedUnique(allApps), SortedUnique({E2E_APP_A, E2E_APP_B, E2E_APP_C}));

        /* AC-3.1/E-8：SELF 仅返回本 admin 数据，不泄露其它 admin 数据 */
        auto query = PolicyQueryFactory::CreateQuery(code);
        ASSERT_NE(query, nullptr);
        for (const auto &admin : {E2E_ADMIN_A, E2E_ADMIN_B}) {
            std::string selfValue;
            ASSERT_TRUE(SUCCEEDED(policyMgr_->GetPolicy(admin, policyName, selfValue, E2E_USER_ID)));
            MessageParcel data;
            MessageParcel reply;
            ASSERT_EQ(query->QueryPolicy(selfValue, data, reply, E2E_USER_ID), ERR_OK);
            int32_t innerRet = -1;
            ASSERT_TRUE(reply.ReadInt32(innerRet));
            ASSERT_EQ(innerRet, ERR_OK);
            std::vector<std::string> selfApps;
            reply.ReadStringVector(&selfApps);
            std::vector<std::string> expected = ReadApps(admin, policyName);
            EXPECT_EQ(SortedUnique(selfApps), SortedUnique(expected));
            EXPECT_EQ(selfApps.size(), 2u);
        }

        /* AC-3.1 完整 SELF 链路：仅在调用方包名可解析（真机）时可达 */
        std::string callerBundle;
        if (ResolveRealCallerBundle(callerBundle)) {
            InsertAdmins({MakeSuperAdmin(callerBundle)});
            ASSERT_EQ(SimulateSet(callerBundle, code, {E2E_APP_C}), ERR_OK);
            std::vector<std::string> selfApps;
            ErrCode selfRet = QueryViaService(code, static_cast<int32_t>(QueryPolicy::SELF), true, selfApps);
            EXPECT_EQ(selfRet, ERR_OK);
            EXPECT_EQ(SortedUnique(selfApps), SortedUnique(ReadApps(callerBundle, policyName)));
            policyMgr_->SetPolicy(callerBundle, policyName, "", "", E2E_USER_ID);
        } else {
            /* UT 环境：调用方不是已激活 admin → SELF 分支必须拒绝，且不得回落到 combined 数据 */
            std::vector<std::string> selfApps;
            EXPECT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::SELF), true, selfApps),
                EdmReturnErrCode::ADMIN_INACTIVE);
            EXPECT_TRUE(selfApps.empty());
        }

        /* AC-3.3：缺省 queryPolicy 与 SELF 行为一致（服务端 data.ReadInt32 失败即保持 SELF） */
        std::vector<std::string> defaultApps;
        std::vector<std::string> explicitSelfApps;
        ErrCode defaultRet = QueryViaService(code, static_cast<int32_t>(QueryPolicy::SELF), false, defaultApps);
        ErrCode explicitSelfRet = QueryViaService(code, static_cast<int32_t>(QueryPolicy::SELF), true,
            explicitSelfApps);
        EXPECT_EQ(defaultRet, explicitSelfRet);
        EXPECT_EQ(SortedUnique(defaultApps), SortedUnique(explicitSelfApps));
        EXPECT_NE(defaultRet, static_cast<ErrCode>(EdmReturnErrCode::EXECUTE_TIME_OUT));
    }
}

/**
 * @tc.name: PermissionConsistencyTest
 * @tc.desc: AD-01/BR-8/D-3：两个新接口码的 config table 权限配置与服务实际使用的 GenericPolicyQuery
 *           权限串必须一致，且单一来源于 EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, PermissionConsistencyTest, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        const PolicyQueryConfigEntry *entry = PolicyQueryConfigTable::FindConfig(code);
        ASSERT_NE(entry, nullptr);
        ASSERT_EQ(entry->code, code);
        ASSERT_STREQ(entry->config.policyName, PolicyNameOf(code).c_str());
        ASSERT_EQ(entry->config.dataType, PolicyDataType::ARRAY_STRING);
        ASSERT_TRUE(entry->config.isPolicySaved);
        ASSERT_TRUE(entry->config.isFeatureEnabled);

        auto query = PolicyQueryFactory::CreateQuery(code);
        ASSERT_NE(query, nullptr);
        /* 服务查询链路实际使用的权限/策略名 */
        EXPECT_EQ(query->GetPolicyName(), PolicyNameOf(code));
        EXPECT_EQ(query->GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""), E2E_VIRTUAL_PERMISSION);
        EXPECT_EQ(query->GetPermission(IPlugin::PermissionType::BYOD_DEVICE_ADMIN, ""), E2E_VIRTUAL_PERMISSION);
        EXPECT_EQ(query->GetPermission(IPlugin::PermissionType::NORMAL_DEVICE_ADMIN, ""), E2E_VIRTUAL_PERMISSION);
        /* config table 与 query 对象一致 */
        EXPECT_EQ(query->GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""),
            entry->config.permissionConfig.GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""));
        EXPECT_EQ(query->GetPermission(IPlugin::PermissionType::BYOD_DEVICE_ADMIN, ""),
            entry->config.permissionConfig.GetPermission(IPlugin::PermissionType::BYOD_DEVICE_ADMIN, ""));
        /* 单一权限来源常量 */
        EXPECT_EQ(E2E_VIRTUAL_PERMISSION, "ohos.permission.ENTERPRISE_MANAGE_VIRTUAL");
    }
}

/**
 * @tc.name: PluginPermissionConsistencyTest
 * @tc.desc: AD-01：插件侧 permissionConfig_ 与查询侧 config table 权限串一致（两码）。
 *           降级披露 D-7-2：插件实例由 dlopen 加载 /system/lib64/edm_plugin 下的插件 SO 注册，UT 环境不保证可用；
 *           不可用时 GTEST_SKIP 并标记为设备补验项（插件侧属性已由 TASK-5 InitPluginAttributeTest 覆盖）。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, PluginPermissionConsistencyTest, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        auto plugin = GetVirtualPlugin(code);
        if (plugin == nullptr) {
            GTEST_SKIP() << "plugin so of code " << code
                         << " is not loadable in this UT environment; verify permission consistency on device";
        }
        const PolicyQueryConfigEntry *entry = PolicyQueryConfigTable::FindConfig(code);
        ASSERT_NE(entry, nullptr);
        EXPECT_EQ(plugin->GetCode(), code);
        EXPECT_EQ(plugin->GetPolicyName(), PolicyNameOf(code));
        EXPECT_EQ(plugin->GetPermission(FuncOperateType::SET, IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""),
            entry->config.permissionConfig.GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""));
        EXPECT_EQ(plugin->GetPermission(FuncOperateType::SET, IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""),
            E2E_VIRTUAL_PERMISSION);
        EXPECT_EQ(plugin->GetPermission(FuncOperateType::REMOVE, IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""),
            E2E_VIRTUAL_PERMISSION);
        EXPECT_EQ(plugin->GetPermission(FuncOperateType::GET, IPlugin::PermissionType::SUPER_DEVICE_ADMIN, ""),
            E2E_VIRTUAL_PERMISSION);
    }
}

/**
 * @tc.name: SetGetRoundTripTest
 * @tc.desc: AC-1.1~1.3/AC-1.5/AC-2.1~2.3/AC-2.5 + Review Focus 1(E-7/E-2/E-6)：经服务级链路写入
 *           {正常包名, 空串, 128B 长包名} 后经真实查询链路回读内容一致；增量合并去重、差集删减、
 *           重复移除幂等、空数组 no-op；两策略互不影响。
 *           降级披露 D-7-1：写入侧用产品同源 BasicArrayStringPlugin + PolicyManager 落库复现。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, SetGetRoundTripTest, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        std::string policyName = PolicyNameOf(code);
        ExpectFirstQueryEmpty(code);

        /* Review Focus 1：空串与 128B 长包名原样存储与回读 */
        std::vector<std::string> firstSet = {E2E_APP_A, E2E_APP_B, E2E_EMPTY_APP, E2E_LONG_APP};
        ASSERT_EQ(SimulateSet(E2E_ADMIN_A, code, firstSet), ERR_OK);
        std::vector<std::string> apps;
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_EQ(SortedUnique(apps), SortedUnique(firstSet));
        EXPECT_EQ(apps.size(), firstSet.size());
        EXPECT_NE(std::find(apps.begin(), apps.end(), E2E_EMPTY_APP), apps.end());
        EXPECT_NE(std::find(apps.begin(), apps.end(), E2E_LONG_APP), apps.end());
        EXPECT_EQ(E2E_LONG_APP.size(), 128u);

        /* AC-1.2/AC-2.2：增量合并去重 */
        ASSERT_EQ(SimulateSet(E2E_ADMIN_A, code, {E2E_APP_B, E2E_APP_C}), ERR_OK);
        apps.clear();
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_EQ(SortedUnique(apps), SortedUnique({E2E_APP_A, E2E_APP_B, E2E_APP_C, E2E_EMPTY_APP, E2E_LONG_APP}));
        EXPECT_EQ(apps.size(), SortedUnique(apps).size());

        /* AC-1.3/AC-2.3 + E-6：差集删减、删除不存在项与重复删除均幂等 */
        ASSERT_EQ(SimulateRemove(E2E_ADMIN_A, code, {E2E_APP_A}), ERR_OK);
        apps.clear();
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_EQ(SortedUnique(apps), SortedUnique({E2E_APP_B, E2E_APP_C, E2E_EMPTY_APP, E2E_LONG_APP}));
        ASSERT_EQ(SimulateRemove(E2E_ADMIN_A, code, {E2E_APP_ABSENT}), ERR_OK);
        ASSERT_EQ(SimulateRemove(E2E_ADMIN_A, code, {E2E_APP_B}), ERR_OK);
        ASSERT_EQ(SimulateRemove(E2E_ADMIN_A, code, {E2E_APP_B}), ERR_OK);
        apps.clear();
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_EQ(SortedUnique(apps), SortedUnique({E2E_APP_C, E2E_EMPTY_APP, E2E_LONG_APP}));

        /* AC-1.5/E-2：空数组 no-op，名单不变 */
        ASSERT_EQ(SimulateSet(E2E_ADMIN_A, code, {}), ERR_OK);
        ASSERT_EQ(SimulateRemove(E2E_ADMIN_A, code, {}), ERR_OK);
        apps.clear();
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_EQ(SortedUnique(apps), SortedUnique({E2E_APP_C, E2E_EMPTY_APP, E2E_LONG_APP}));

        /* AC-2.5：两策略互相独立（当前策略数据不影响另一策略，另一策略首查仍为空） */
        uint32_t otherCode = (code == static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS)) ?
            static_cast<uint32_t>(EdmInterfaceCode::ALLOWED_INSTALL_APPS) :
            static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS);
        EXPECT_NE(PolicyNameOf(otherCode), policyName);
        if (otherCode > code) {
            std::vector<std::string> otherApps;
            ASSERT_EQ(QueryViaService(otherCode, static_cast<int32_t>(QueryPolicy::ALL), true, otherApps), ERR_OK);
            EXPECT_TRUE(otherApps.empty());
        }
    }
}

/**
 * @tc.name: SetGetRoundTripViaServiceChainTest
 * @tc.desc: AC-1.1/AC-2.1 端到端：经真实 HandleDevicePolicyNew(SET) → GetDevicePolicyNew(GET/ALL) 全链路
 *           写入并回读一致。降级披露 D-7-2：依赖插件 SO（dlopen），不可用时 GTEST_SKIP 记为设备补验项。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, SetGetRoundTripViaServiceChainTest, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        auto plugin = GetVirtualPlugin(code);
        if (plugin == nullptr) {
            GTEST_SKIP() << "plugin so of code " << code
                         << " is not loadable in this UT environment; verify SET chain on device";
        }
        ExpectFirstQueryEmpty(code);
        uint32_t setCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET), code);
        MessageParcel data;
        MessageParcel reply;
        data.WriteStringVector(std::vector<std::string> {E2E_APP_A, E2E_APP_B});
        ErrCode setRet = edmMgr_->HandleDevicePolicyNew(setCode, data, reply, E2E_USER_ID);
        ASSERT_EQ(setRet, ERR_OK);

        std::vector<std::string> apps;
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_EQ(SortedUnique(apps), SortedUnique({E2E_APP_A, E2E_APP_B}));

        uint32_t removeCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE), code);
        MessageParcel removeData;
        MessageParcel removeReply;
        removeData.WriteStringVector(std::vector<std::string> {E2E_APP_A});
        ASSERT_EQ(edmMgr_->HandleDevicePolicyNew(removeCode, removeData, removeReply, E2E_USER_ID), ERR_OK);
        apps.clear();
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_EQ(SortedUnique(apps), SortedUnique({E2E_APP_B}));

        /* R1 互斥适配：轮末清空本策略 combined，避免下一策略码的 SET 被互斥拒绝（BR-10） */
        MessageParcel cleanupData;
        MessageParcel cleanupReply;
        cleanupData.WriteStringVector(std::vector<std::string> {E2E_APP_B});
        ASSERT_EQ(edmMgr_->HandleDevicePolicyNew(removeCode, cleanupData, cleanupReply, E2E_USER_ID), ERR_OK);
        apps.clear();
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_TRUE(apps.empty());
    }
}

/**
 * @tc.name: AdminRemoveConvergenceTest
 * @tc.desc: AC-4.1/AC-4.2(BR-7)：A、B 均设置后移除 A，ALL 仅含 B 的名单且 A 的 admin 数据被清除；
 *           A 身份再调用 set/remove 时服务端 admin 门禁返回 9200001。
 *           降级披露 D-7-1：收敛计算复用 PluginManager::RemoveAdminItem 同源逻辑；admin 注册表移除用
 *           AdminManager 既有接口，未走完整 removeAdmin IPC（该链路属 admin 管理既有能力）。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, AdminRemoveConvergenceTest, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        std::string policyName = PolicyNameOf(code);
        AdminManager::GetInstance()->ClearAdmins();
        InsertAdmins({MakeSuperAdmin(E2E_ADMIN_A), MakeSuperAdmin(E2E_ADMIN_B)});
        ExpectFirstQueryEmpty(code);
        ASSERT_EQ(SimulateSet(E2E_ADMIN_A, code, {E2E_APP_A, E2E_APP_B}), ERR_OK);
        ASSERT_EQ(SimulateSet(E2E_ADMIN_B, code, {E2E_APP_B, E2E_APP_C}), ERR_OK);
        std::vector<std::string> apps;
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        ASSERT_EQ(SortedUnique(apps), SortedUnique({E2E_APP_A, E2E_APP_B, E2E_APP_C}));

        /* 移除 A：策略数据收敛 + admin 注册表移除（ClearAdmins 后仅重建 B，等价 removeAdmin 后的注册表状态） */
        SimulateAdminRemove(E2E_ADMIN_A, code);
        AdminManager::GetInstance()->ClearAdmins();
        InsertAdmins({MakeSuperAdmin(E2E_ADMIN_B)});
        EXPECT_EQ(AdminManager::GetInstance()->GetAdminByPkgName(E2E_ADMIN_A, E2E_USER_ID), nullptr);
        EXPECT_NE(AdminManager::GetInstance()->GetAdminByPkgName(E2E_ADMIN_B, E2E_USER_ID), nullptr);

        /* AC-4.1：ALL 仅含 B 的名单 */
        apps.clear();
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_EQ(SortedUnique(apps), SortedUnique({E2E_APP_B, E2E_APP_C}));
        EXPECT_EQ(std::find(apps.begin(), apps.end(), E2E_APP_A), apps.end());
        /* A 的 admin 级数据已清除 */
        std::string removedValue;
        EXPECT_TRUE(FAILED(policyMgr_->GetPolicy(E2E_ADMIN_A, policyName, removedValue, E2E_USER_ID)));

        /* AC-4.2：A 身份再调用 set/remove → 9200001（HandleDevicePolicyNew 的授权门禁，不依赖插件 SO） */
        uint32_t setCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET), code);
        EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(E2E_ADMIN_A),
            Return(ERR_OK)));
        EXPECT_EQ(edmMgr_->CheckHandleDevicePolicyNewPermission(setCode, E2E_ADMIN_A, policyName, E2E_USER_ID),
            EdmReturnErrCode::ADMIN_INACTIVE);
        /* 对照组：仍激活的 B 不返回 9200001 */
        EXPECT_NE(edmMgr_->CheckHandleDevicePolicyNewPermission(setCode, E2E_ADMIN_B, policyName, E2E_USER_ID),
            static_cast<ErrCode>(EdmReturnErrCode::ADMIN_INACTIVE));
    }
}

/**
 * @tc.name: ReloadAfterRestartTest
 * @tc.desc: AC-1.4/AC-2.4(BR-4/I-1/Review Focus 5)：写入后以全新 PolicyManager 实例从 RDB 重载
 *           （等价服务进程重启的加载流程），ALL 与 SELF 作用域结果与重载前完全一致，combined 不漂移。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, ReloadAfterRestartTest, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        std::string policyName = PolicyNameOf(code);
        ExpectFirstQueryEmpty(code);
        ASSERT_EQ(SimulateSet(E2E_ADMIN_A, code, {E2E_APP_A, E2E_APP_B}), ERR_OK);
        ASSERT_EQ(SimulateSet(E2E_ADMIN_B, code, {E2E_APP_C}), ERR_OK);

        std::vector<std::string> beforeAll;
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, beforeAll), ERR_OK);
        std::string beforeSelfA;
        ASSERT_TRUE(SUCCEEDED(policyMgr_->GetPolicy(E2E_ADMIN_A, policyName, beforeSelfA, E2E_USER_ID)));
        std::string beforeSelfB;
        ASSERT_TRUE(SUCCEEDED(policyMgr_->GetPolicy(E2E_ADMIN_B, policyName, beforeSelfB, E2E_USER_ID)));

        /* 模拟服务重启：全新实例 + Init() 触发 UserPolicyManager 从 RDB 重新加载 */
        auto reloaded = std::make_shared<PolicyManager>();
        reloaded->Init(std::vector<int32_t> {E2E_USER_ID});
        edmMgr_->policyMgr_ = reloaded;

        std::vector<std::string> afterAll;
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, afterAll), ERR_OK);
        EXPECT_EQ(SortedUnique(afterAll), SortedUnique(beforeAll));
        std::string afterSelfA;
        ASSERT_TRUE(SUCCEEDED(reloaded->GetPolicy(E2E_ADMIN_A, policyName, afterSelfA, E2E_USER_ID)));
        EXPECT_EQ(afterSelfA, beforeSelfA);
        std::string afterSelfB;
        ASSERT_TRUE(SUCCEEDED(reloaded->GetPolicy(E2E_ADMIN_B, policyName, afterSelfB, E2E_USER_ID)));
        EXPECT_EQ(afterSelfB, beforeSelfB);

        edmMgr_->policyMgr_ = PolicyManager::GetInstance();
    }
}

/**
 * @tc.name: CorruptedParcelNoCrashTest
 * @tc.desc: AC-DFX.1(E-9)：对 NEW 接口码(1249/1250)注入截断/字段错位/类型错配报文，直接调用 stub 入口
 *           OnRemoteRequest → 返回明确错误码、reply 可读、进程存活（后续正常请求仍可服务）、无崩溃。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, CorruptedParcelNoCrashTest, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        uint32_t getCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET), code);
        uint32_t setCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET), code);
        MessageOption option;

        /* 子用例 1：截断报文——只有 interface token，userId/queryPolicy/载荷全部缺失 */
        {
            MessageParcel data;
            MessageParcel reply;
            data.WriteInterfaceToken(edmMgr_->GetDescriptor());
            EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists)
                .WillRepeatedly(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));
            int32_t ipcRet = edmMgr_->OnRemoteRequest(getCode, data, reply, option);
            EXPECT_EQ(ipcRet, ERR_OK);
            int32_t bizRet = 0;
            ASSERT_TRUE(reply.ReadInt32(bizRet));
            EXPECT_EQ(bizRet, static_cast<int32_t>(EdmReturnErrCode::UID_INVALID));
        }

        /* 子用例 2：字段错位——queryPolicy 位置写入字符串，导致读出非法枚举值（走 ALL 分支，不得崩溃） */
        {
            MessageParcel data;
            MessageParcel reply;
            data.WriteInterfaceToken(edmMgr_->GetDescriptor());
            data.WriteInt32(E2E_USER_ID);
            data.WriteString("misaligned-query-policy-field");
            EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists)
                .WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
            int32_t ipcRet = edmMgr_->OnRemoteRequest(getCode, data, reply, option);
            EXPECT_EQ(ipcRet, ERR_OK);
            int32_t bizRet = 0;
            ASSERT_TRUE(reply.ReadInt32(bizRet));
            EXPECT_TRUE(bizRet == ERR_OK || bizRet == static_cast<int32_t>(EdmReturnErrCode::PERMISSION_DENIED) ||
                bizRet == static_cast<int32_t>(EdmReturnErrCode::ADMIN_INACTIVE) ||
                bizRet == static_cast<int32_t>(EdmReturnErrCode::UID_INVALID));
            EXPECT_NE(bizRet, static_cast<int32_t>(EdmReturnErrCode::EXECUTE_TIME_OUT));
        }

        /* 子用例 3：类型错配——SET 载荷应为字符串数组，实际写入 int32（插件反序列化必须失败） */
        {
            MessageParcel data;
            MessageParcel reply;
            data.WriteInterfaceToken(edmMgr_->GetDescriptor());
            data.WriteInt32(E2E_USER_ID);
            data.WriteInt32(static_cast<int32_t>(E2E_APP_A.size()));
            EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists)
                .WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
            int32_t ipcRet = edmMgr_->OnRemoteRequest(setCode, data, reply, option);
            EXPECT_EQ(ipcRet, ERR_OK);
            int32_t bizRet = 0;
            ASSERT_TRUE(reply.ReadInt32(bizRet));
            /* 插件不可用时为 INTERFACE_UNSUPPORTED(801)，可用时为反序列化错误码；两者均不得为成功 */
            EXPECT_NE(bizRet, ERR_OK);
        }

        /* 进程存活：畸形报文之后正常请求仍可被服务（无挂死） */
        EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists)
            .WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));
        std::vector<std::string> apps;
        EXPECT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
    }
}

/**
 * @tc.name: CorruptedStoredPolicyNoCrashTest
 * @tc.desc: AC-DFX.1：存储层被写入非法 JSON（等价 RDB 数据损坏）时查询链路不崩溃、reply 结构完整。
 *           FINDING-1（产品缺陷，本 Task 只记录不修改）：IPolicyQuery::GetArrayStringPolicy
 *           (ipolicy_query.cpp:65-72) 未校验 ArrayStringSerializer::Deserialize 返回值，损坏数据被静默
 *           降级为空名单并返回 ERR_OK，缺少 DFX 可观测性；本用例锁定现网行为，修复后需同步更新断言。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, CorruptedStoredPolicyNoCrashTest, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        std::string policyName = PolicyNameOf(code);
        ASSERT_TRUE(SUCCEEDED(policyMgr_->SetPolicy(E2E_ADMIN_A, policyName, E2E_BROKEN_POLICY_DATA,
            E2E_BROKEN_POLICY_DATA, E2E_USER_ID)));
        std::vector<std::string> apps;
        ErrCode ret = QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps);
        EXPECT_EQ(ret, ERR_OK);
        EXPECT_TRUE(apps.empty());
        /* 损坏数据不得被误报为服务超时/不可用 */
        EXPECT_NE(ret, static_cast<ErrCode>(EdmReturnErrCode::EXECUTE_TIME_OUT));
    }
}

/**
 * @tc.name: AccountIdBoundaryTest
 * @tc.desc: Review Focus 3：accountId=0（机主）与大值 INT32_MAX 经服务级校验/查询路径的行为，与既有
 *           bundle 策略（DISALLOWED_UNINSTALL_BUNDLES，同为 config table ARRAY_STRING 条目）逐一对齐；
 *           账号不存在时两码与参照策略同返回 UID_INVALID。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, AccountIdBoundaryTest, TestSize.Level1)
{
    ASSERT_EQ(SimulateSet(E2E_ADMIN_A, static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS),
        {E2E_APP_A}), ERR_OK);
    std::vector<int32_t> boundaryUserIds = {0, INT32_MAX};
    for (int32_t userId : boundaryUserIds) {
        ErrCode referenceRet = ERR_OK;
        std::vector<std::string> referenceApps;
        bool isFirstCode = true;
        for (uint32_t code : VirtualPolicyCodes()) {
            std::vector<std::string> apps;
            ErrCode ret = QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps, userId);
            EXPECT_TRUE(ret == ERR_OK || ret == static_cast<ErrCode>(EdmReturnErrCode::UID_INVALID))
                << "unexpected ret " << ret << " for code " << code << " userId " << userId;
            /* 边界账号下无数据：userId=100 写入的名单不得串到其它账号 */
            EXPECT_TRUE(apps.empty()) << "policy leaked across accountId, code " << code;
            if (isFirstCode) {
                referenceRet = ret;
                referenceApps = apps;
                isFirstCode = false;
            } else {
                /* 两个新码之间行为一致 */
                EXPECT_EQ(ret, referenceRet);
                EXPECT_EQ(SortedUnique(apps), SortedUnique(referenceApps));
            }
        }
        /* 与既有 bundle 策略（同数据类型、同 GenericPolicyQuery 通道）行为一致 */
        std::vector<std::string> bundleApps;
        ErrCode bundleRet = QueryViaService(E2E_REFERENCE_CODE, static_cast<int32_t>(QueryPolicy::ALL), true,
            bundleApps, userId);
        EXPECT_EQ(bundleRet, referenceRet);
        EXPECT_EQ(bundleApps.empty(), referenceApps.empty());
    }
    /* 对照组：写入时的 userId=100 仍可查到数据，证明上面的空结果来自账号隔离而非写入失败 */
    std::vector<std::string> ownerApps;
    ASSERT_EQ(QueryViaService(static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS),
        static_cast<int32_t>(QueryPolicy::ALL), true, ownerApps), ERR_OK);
    EXPECT_EQ(SortedUnique(ownerApps), SortedUnique({E2E_APP_A}));

    /* 账号不存在（服务端账号校验失败）：新码与参照策略同出口 */
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists)
        .WillRepeatedly(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));
    for (uint32_t code : VirtualPolicyCodes()) {
        std::vector<std::string> apps;
        EXPECT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps, 0),
            EdmReturnErrCode::UID_INVALID);
    }
    std::vector<std::string> bundleApps;
    EXPECT_EQ(QueryViaService(E2E_REFERENCE_CODE, static_cast<int32_t>(QueryPolicy::ALL), true, bundleApps, 0),
        EdmReturnErrCode::UID_INVALID);
}

/**
 * @tc.name: ConcurrentSetTest
 * @tc.desc: I-3/Review Focus 2：4 线程 × 25 次并发 add（各自 admin、各自包名），临界区使用与
 *           PluginManager::UpdateDevicePolicy 完全相同的产品串行化原语
 *           （policyStripes_[ConflictGroupRegistry::GetConflictGroupId(code)]），终态 ALL = 全部并发项
 *           并集且无丢失，各 admin 自身名单完整。
 *           降级披露 D-7-1：写入计算复用产品同源 BasicArrayStringPlugin；插件派发层的并发在
 *           ConcurrentSetViaServiceChainTest 中按插件可用性覆盖。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, ConcurrentSetTest, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS);
    std::string policyName = PolicyNameOf(code);
    ExpectFirstQueryEmpty(code);

    int32_t groupId = ConflictGroupRegistry::GetInstance().GetConflictGroupId(code);
    ASSERT_GE(groupId, 0);
    ASSERT_LT(static_cast<size_t>(groupId), static_cast<size_t>(ConflictGroupId::END));
    std::vector<std::string> threadAdmins;
    std::vector<std::string> expectedUnion;
    for (int32_t i = 0; i < E2E_THREAD_NUM; i++) {
        std::string admin = E2E_ADMIN_A + std::to_string(i);
        threadAdmins.push_back(admin);
        InsertAdmins({MakeSuperAdmin(admin)});
        for (int32_t j = 0; j < E2E_THREAD_LOOP; j++) {
            expectedUnion.push_back(E2E_CONCURRENT_PREFIX + std::to_string(i) + "_" + std::to_string(j));
        }
    }

    std::atomic<int32_t> failedCount {0};
    std::vector<std::thread> workers;
    for (int32_t i = 0; i < E2E_THREAD_NUM; i++) {
        workers.emplace_back([this, &threadAdmins, &failedCount, &groupId, code, i]() {
            for (int32_t j = 0; j < E2E_THREAD_LOOP; j++) {
                std::string app = E2E_CONCURRENT_PREFIX + std::to_string(i) + "_" + std::to_string(j);
                /* 与 PluginManager::UpdateDevicePolicy 相同的按冲突组串行化临界区 */
                std::unique_lock<std::mutex> codeLock(PluginManager::policyStripes_[static_cast<size_t>(groupId)]);
                if (FAILED(SimulateSet(threadAdmins[static_cast<size_t>(i)], code, {app}))) {
                    failedCount++;
                }
            }
        });
    }
    for (auto &worker : workers) {
        worker.join();
    }
    EXPECT_EQ(failedCount.load(), 0);

    std::vector<std::string> apps;
    ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
    EXPECT_EQ(apps.size(), static_cast<size_t>(E2E_THREAD_NUM * E2E_THREAD_LOOP));
    EXPECT_EQ(SortedUnique(apps), SortedUnique(expectedUnion));
    for (int32_t i = 0; i < E2E_THREAD_NUM; i++) {
        std::vector<std::string> ownApps = ReadApps(threadAdmins[static_cast<size_t>(i)], policyName);
        EXPECT_EQ(ownApps.size(), static_cast<size_t>(E2E_THREAD_LOOP));
    }
}

/**
 * @tc.name: ConcurrentSetViaServiceChainTest
 * @tc.desc: I-3 端到端：多线程并发经真实 HandleDevicePolicyNew(SET) 增量写入同一策略，policyStripes_
 *           串行化下终态 ALL = 全部并发项并集、无丢更新。
 *           降级披露 D-7-2：依赖插件 SO（dlopen），不可用时 GTEST_SKIP 记为设备补验项。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, ConcurrentSetViaServiceChainTest, TestSize.Level1)
{
    uint32_t code = static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS);
    auto plugin = GetVirtualPlugin(code);
    if (plugin == nullptr) {
        GTEST_SKIP() << "plugin so of code " << code
                     << " is not loadable in this UT environment; verify concurrent SET chain on device";
    }
    ExpectFirstQueryEmpty(code);
    uint32_t setCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET), code);
    std::vector<std::string> expectedUnion;
    for (int32_t i = 0; i < E2E_THREAD_NUM; i++) {
        for (int32_t j = 0; j < E2E_THREAD_LOOP; j++) {
            expectedUnion.push_back(E2E_CONCURRENT_PREFIX + std::to_string(i) + "_" + std::to_string(j));
        }
    }
    std::atomic<int32_t> failedCount {0};
    std::vector<std::thread> workers;
    for (int32_t i = 0; i < E2E_THREAD_NUM; i++) {
        workers.emplace_back([this, &failedCount, setCode, i]() {
            for (int32_t j = 0; j < E2E_THREAD_LOOP; j++) {
                std::string app = E2E_CONCURRENT_PREFIX + std::to_string(i) + "_" + std::to_string(j);
                MessageParcel data;
                MessageParcel reply;
                data.WriteStringVector(std::vector<std::string> {app});
                if (FAILED(edmMgr_->HandleDevicePolicyNew(setCode, data, reply, E2E_USER_ID))) {
                    failedCount++;
                }
            }
        });
    }
    for (auto &worker : workers) {
        worker.join();
    }
    EXPECT_EQ(failedCount.load(), 0);
    std::vector<std::string> apps;
    ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
    EXPECT_EQ(SortedUnique(apps), SortedUnique(expectedUnion));
}

/**
 * @tc.name: InvalidAccount9200012Test
 * @tc.desc: AC-3.8(E-4)/AC-1.6(E-1)：服务端参数校验负例。
 *           (a) 账号不存在：NEW 通道实际返回 UID_INVALID(9200006)。
 *               历史 FINDING-2（规格与实现差异）已消解：spec AC-3.8/E-4 已按 F-4 裁决修订为
 *               9200006，与复用的 GetDevicePolicyNew/HandleDevicePolicyNew 账号校验出口一致
 *               (enterprise_device_mgr_ability.cpp:1832/1920)。
 *           (b) 名单超限：服务端唯一真实 9200019 出口，超限拒绝且已存名单不变（原子拒绝）。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, InvalidAccount9200012Test, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        /* (a) 账号不存在 → 服务端拒绝，返回明确错误码（9200006，spec 已按 F-4 修订一致） */
        EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists)
            .WillRepeatedly(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));
        std::vector<std::string> apps;
        ErrCode invalidAccountRet = QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps,
            E2E_USER_ID);
        EXPECT_EQ(invalidAccountRet, EdmReturnErrCode::UID_INVALID);
        EXPECT_NE(invalidAccountRet, ERR_OK);
        EXPECT_TRUE(apps.empty());
        EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists)
            .WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_OK)));

        /* (b) 名单超限 → 9200019（overMaxReturnErrCode_，DEC-07/F-7）且不落库 */
        ASSERT_EQ(SimulateSet(E2E_ADMIN_A, code, {E2E_APP_A}), ERR_OK);
        std::vector<std::string> overSizeInput = MakeApps(EdmConstants::APPID_MAX_SIZE + 1, E2E_OVER_SIZE_PREFIX);
        ErrCode overSizeRet = SimulateSet(E2E_ADMIN_A, code, overSizeInput);
        EXPECT_EQ(overSizeRet, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
        EXPECT_EQ(overSizeRet, 9200019);
        apps.clear();
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_EQ(SortedUnique(apps), SortedUnique({E2E_APP_A}));

        /* 合并后超限同样拒绝（E-1 原子拒绝）：先补足 199 项，与上面 {E2E_APP_A} 种子并集后恰为上限 200 项
         * （200<=APPID_MAX_SIZE 故接受），再新增 2 项时合并后为 202>200 → 拒绝且已存名单不变（仍 200 项） */
        ASSERT_EQ(SimulateSet(E2E_ADMIN_A, code, MakeApps(EdmConstants::APPID_MAX_SIZE - 1, E2E_OVER_SIZE_PREFIX)),
            ERR_OK);
        ErrCode mergeOverSizeRet = SimulateSet(E2E_ADMIN_A, code, {E2E_APP_B, E2E_APP_C});
        EXPECT_EQ(mergeOverSizeRet, EdmReturnErrCode::POLICY_LIST_OVER_SIZE);
        apps.clear();
        ASSERT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_EQ(apps.size(), static_cast<size_t>(EdmConstants::APPID_MAX_SIZE));
    }
}

/**
 * @tc.name: AdminInactive9200001Test
 * @tc.desc: AC-3.5：调用应用不是设备已激活 admin → 9200001。覆盖 GET(SELF 分支完整链路，调用方包名
 *           无法解析为已激活 admin) 与 SET(HandleDevicePolicyNew 的授权门禁
 *           CheckHandleDevicePolicyNewPermission，不依赖插件 SO)；对照组：已激活 admin 不返回 9200001。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, AdminInactive9200001Test, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        std::string policyName = PolicyNameOf(code);
        /* GET SELF：UT 进程调用方不是已激活 admin（ipolicy_query.cpp:134-141） */
        std::vector<std::string> apps;
        ErrCode selfRet = QueryViaService(code, static_cast<int32_t>(QueryPolicy::SELF), true, apps);
        EXPECT_EQ(selfRet, EdmReturnErrCode::ADMIN_INACTIVE);
        EXPECT_EQ(selfRet, 9200001);
        EXPECT_TRUE(apps.empty());

        /* SET/REMOVE：未激活包名 → 9200001 */
        EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(E2E_CALLER_NOT_ADMIN),
            Return(ERR_OK)));
        uint32_t setCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET), code);
        uint32_t removeCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE), code);
        EXPECT_EQ(edmMgr_->CheckHandleDevicePolicyNewPermission(setCode, E2E_CALLER_NOT_ADMIN, policyName,
            E2E_USER_ID), EdmReturnErrCode::ADMIN_INACTIVE);
        EXPECT_EQ(edmMgr_->CheckHandleDevicePolicyNewPermission(removeCode, E2E_CALLER_NOT_ADMIN, policyName,
            E2E_USER_ID), EdmReturnErrCode::ADMIN_INACTIVE);
        EXPECT_EQ(AdminManager::GetInstance()->GetAdminByPkgName(E2E_CALLER_NOT_ADMIN, E2E_USER_ID), nullptr);

        /* 对照组：已激活 admin 不再返回 9200001（插件 SO 不可用时后续校验可能返回其它错误码） */
        EXPECT_NE(edmMgr_->CheckHandleDevicePolicyNewPermission(setCode, E2E_ADMIN_A, policyName, E2E_USER_ID),
            static_cast<ErrCode>(EdmReturnErrCode::ADMIN_INACTIVE));
    }
}

/**
 * @tc.name: PermissionDenied201Test
 * @tc.desc: AC-3.4：调用应用未持有 ohos.permission.ENTERPRISE_MANAGE_VIRTUAL → 201。
 *           覆盖 GET(ALL 分支 CheckElementNullPermissionNew 完整链路) 与 SET/REMOVE
 *           (CheckHandlePolicyPermission，set/remove 与 get 共用同一权限原语)；
 *           另覆盖 SET 空权限串 → 201。对照组：持有权限时返回 ERR_OK。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, PermissionDenied201Test, TestSize.Level1)
{
    for (uint32_t code : VirtualPolicyCodes()) {
        std::string policyName = PolicyNameOf(code);
        EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(E2E_VIRTUAL_PERMISSION)))
            .WillRepeatedly(Return(false));

        std::vector<std::string> apps;
        ErrCode getRet = QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps);
        EXPECT_EQ(getRet, EdmReturnErrCode::PERMISSION_DENIED);
        EXPECT_EQ(getRet, 201);
        EXPECT_TRUE(apps.empty());

        auto admin = AdminManager::GetInstance()->GetAdminByPkgName(E2E_ADMIN_A, E2E_USER_ID);
        ASSERT_NE(admin, nullptr);
        ErrCode setRet = permissionCheckerMock_->CheckHandlePolicyPermission(FuncOperateType::SET, admin, policyName,
            E2E_VIRTUAL_PERMISSION, E2E_USER_ID);
        EXPECT_EQ(setRet, EdmReturnErrCode::PERMISSION_DENIED);
        ErrCode removeRet = permissionCheckerMock_->CheckHandlePolicyPermission(FuncOperateType::REMOVE, admin,
            policyName, E2E_VIRTUAL_PERMISSION, E2E_USER_ID);
        EXPECT_EQ(removeRet, EdmReturnErrCode::PERMISSION_DENIED);
        /* SET 操作权限串为空 → 201（CheckHandlePolicyPermission 首条规则） */
        EXPECT_EQ(permissionCheckerMock_->CheckHandlePolicyPermission(FuncOperateType::SET, admin, policyName, "",
            E2E_USER_ID), EdmReturnErrCode::PERMISSION_DENIED);

        /* 对照组：持有权限 → 通过 */
        EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(E2E_VIRTUAL_PERMISSION)))
            .WillRepeatedly(Return(true));
        apps.clear();
        EXPECT_EQ(QueryViaService(code, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
        EXPECT_EQ(permissionCheckerMock_->CheckHandlePolicyPermission(FuncOperateType::SET, admin, policyName,
            E2E_VIRTUAL_PERMISSION, E2E_USER_ID), ERR_OK);
    }
}

/**
 * @tc.name: MutexViaServiceChainTest
 * @tc.desc: AC-5.1/5.2/5.4/5.6(R1/BR-10)：黑白名单设备级互斥端到端（真实 HandleDevicePolicyNew 链路）。
 *           白名单非空→设黑名单拒 9200010 且不落库；get/remove 不受互斥限制；白名单清空后黑名单可设置；
 *           反向（黑名单非空→设白名单拒绝）对称成立。
 *           降级披露 D-7-2：依赖插件 SO（dlopen），不可用时 GTEST_SKIP 记为设备补验项。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, MutexViaServiceChainTest, TestSize.Level1)
{
    uint32_t disallowedCode = static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS);
    uint32_t allowedCode = static_cast<uint32_t>(EdmInterfaceCode::ALLOWED_INSTALL_APPS);
    if (GetVirtualPlugin(disallowedCode) == nullptr || GetVirtualPlugin(allowedCode) == nullptr) {
        GTEST_SKIP() << "plugin so not loadable in this UT environment; verify mutex chain on device";
    }
    uint32_t setAllowed = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET), allowedCode);
    uint32_t setDisallowed = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET), disallowedCode);
    uint32_t removeAllowed = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE), allowedCode);
    uint32_t removeDisallowed = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE), disallowedCode);

    /* 白名单设置成功 */
    MessageParcel d1;
    MessageParcel r1;
    d1.WriteStringVector(std::vector<std::string> {E2E_APP_A});
    ASSERT_EQ(edmMgr_->HandleDevicePolicyNew(setAllowed, d1, r1, E2E_USER_ID), ERR_OK);

    /* AC-5.1：白名单非空时设黑名单 → 9200010，黑名单不落库 */
    MessageParcel d2;
    MessageParcel r2;
    d2.WriteStringVector(std::vector<std::string> {E2E_APP_B});
    EXPECT_EQ(edmMgr_->HandleDevicePolicyNew(setDisallowed, d2, r2, E2E_USER_ID),
        static_cast<ErrCode>(EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED));
    std::vector<std::string> apps;
    /* AC-5.6：get 不受互斥限制，返回空数组而非错误 */
    ASSERT_EQ(QueryViaService(disallowedCode, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
    EXPECT_TRUE(apps.empty());

    /* AC-5.6：remove 黑名单不受互斥限制（幂等成功） */
    MessageParcel d3;
    MessageParcel r3;
    d3.WriteStringVector(std::vector<std::string> {E2E_APP_B});
    EXPECT_EQ(edmMgr_->HandleDevicePolicyNew(removeDisallowed, d3, r3, E2E_USER_ID), ERR_OK);

    /* AC-5.4：白名单清空后黑名单可设置 */
    MessageParcel d4;
    MessageParcel r4;
    d4.WriteStringVector(std::vector<std::string> {E2E_APP_A});
    ASSERT_EQ(edmMgr_->HandleDevicePolicyNew(removeAllowed, d4, r4, E2E_USER_ID), ERR_OK);
    MessageParcel d5;
    MessageParcel r5;
    d5.WriteStringVector(std::vector<std::string> {E2E_APP_B});
    ASSERT_EQ(edmMgr_->HandleDevicePolicyNew(setDisallowed, d5, r5, E2E_USER_ID), ERR_OK);
    apps.clear();
    ASSERT_EQ(QueryViaService(disallowedCode, static_cast<int32_t>(QueryPolicy::ALL), true, apps), ERR_OK);
    EXPECT_EQ(SortedUnique(apps), SortedUnique({E2E_APP_B}));

    /* AC-5.2：反向对称——黑名单非空时设白名单 → 9200010 */
    MessageParcel d6;
    MessageParcel r6;
    d6.WriteStringVector(std::vector<std::string> {E2E_APP_C});
    EXPECT_EQ(edmMgr_->HandleDevicePolicyNew(setAllowed, d6, r6, E2E_USER_ID),
        static_cast<ErrCode>(EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED));

    /* 清理本轮状态（TearDown 亦会 ClearVirtualPolicies，双保险） */
    MessageParcel d7;
    MessageParcel r7;
    d7.WriteStringVector(std::vector<std::string> {E2E_APP_B});
    ASSERT_EQ(edmMgr_->HandleDevicePolicyNew(removeDisallowed, d7, r7, E2E_USER_ID), ERR_OK);
}

/**
 * @tc.name: ConcurrentMutexNoCoexistTest
 * @tc.desc: AC-5.7(R1/I-6)：双线程多轮并发交叉设置黑白名单。GROUP_VIRTUAL_APPS 冲突组使两码在
 *           UpdateDevicePolicy 中取同一 policyStripes_ 槽位串行执行，每轮恰好一方成功（ERR_OK）、
 *           另一方被互斥拒绝（9200010），终态黑白 combined 不同时非空，全程无死锁。
 *           若冲突组漏注册（两码取不同槽位），check-then-act 竞态可致双方同轮成功 → 本用例 RED。
 *           降级披露 D-7-2：依赖插件 SO（dlopen），不可用时 GTEST_SKIP 记为设备补验项。
 * @tc.type: FUNC
 */
HWTEST_F(VirtualAppsPolicyE2ETest, ConcurrentMutexNoCoexistTest, TestSize.Level1)
{
    uint32_t disallowedCode = static_cast<uint32_t>(EdmInterfaceCode::DISALLOWED_INSTALL_APPS);
    uint32_t allowedCode = static_cast<uint32_t>(EdmInterfaceCode::ALLOWED_INSTALL_APPS);
    if (GetVirtualPlugin(disallowedCode) == nullptr || GetVirtualPlugin(allowedCode) == nullptr) {
        GTEST_SKIP() << "plugin so not loadable in this UT environment; verify concurrent mutex on device";
    }
    const int32_t mutexRounds = 20;
    for (int32_t round = 0; round < mutexRounds; round++) {
        std::string app = E2E_CONCURRENT_PREFIX + "mutex_" + std::to_string(round);
        std::atomic<int32_t> okCount {0};
        std::atomic<int32_t> conflictCount {0};
        std::atomic<int32_t> otherCount {0};
        auto setOnce = [this, &app, &okCount, &conflictCount, &otherCount](uint32_t code) {
            MessageParcel data;
            MessageParcel reply;
            data.WriteStringVector(std::vector<std::string> {app});
            ErrCode ret = edmMgr_->HandleDevicePolicyNew(
                POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET), code), data, reply, E2E_USER_ID);
            if (ret == ERR_OK) {
                okCount++;
            } else if (ret == static_cast<ErrCode>(EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED)) {
                conflictCount++;
            } else {
                otherCount++;
            }
        };
        std::thread t1(setOnce, disallowedCode);
        std::thread t2(setOnce, allowedCode);
        t1.join();
        t2.join();
        EXPECT_EQ(otherCount.load(), 0);
        /* 组内串行化下每轮确定性结果：恰一方成功、一方被互斥拒绝 */
        EXPECT_EQ(okCount.load(), 1);
        EXPECT_EQ(conflictCount.load(), 1);
        /* I-6 不变量：黑白 combined 不同时非空，且恰有一侧非空 */
        std::string disallowedCombined;
        std::string allowedCombined;
        policyMgr_->GetPolicy("", PolicyName::POLICY_DISALLOWED_INSTALL_APPS, disallowedCombined, E2E_USER_ID);
        policyMgr_->GetPolicy("", PolicyName::POLICY_ALLOWED_INSTALL_APPS, allowedCombined, E2E_USER_ID);
        EXPECT_TRUE(disallowedCombined.empty() || allowedCombined.empty());
        EXPECT_TRUE(disallowedCombined.empty() != allowedCombined.empty());
        /* 清理本轮：移空获胜侧，进入下一轮 */
        uint32_t winnerCode = disallowedCombined.empty() ? allowedCode : disallowedCode;
        MessageParcel removeData;
        MessageParcel removeReply;
        removeData.WriteStringVector(std::vector<std::string> {app});
        ASSERT_EQ(edmMgr_->HandleDevicePolicyNew(
            POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE), winnerCode),
            removeData, removeReply, E2E_USER_ID), ERR_OK);
    }
}

namespace {
const std::string RUNNING_POLICY = PolicyName::POLICY_DISALLOWED_RUNNING_APPS;
const std::string RUNNING_APP_X = "com.edm.running.e2e.x";
const std::string RUNNING_APP_Y = "com.edm.running.e2e.y";
const std::string RUNNING_APP_Z = "com.edm.running.e2e.z";
constexpr int32_t RUNNING_USER_100 = 100;
constexpr int32_t RUNNING_USER_101 = 101;
constexpr int32_t RUNNING_ACCOUNT_ERROR_USER = 102;
constexpr int32_t RUNNING_INVALID_USER = 999999;
} // namespace

/* Running-list tests reuse the real PolicyManager and GenericPolicyQuery path without skipping SO errors. */
class VirtualRunningAppsPolicyE2ETest : public VirtualAppsPolicyE2ETest {
public:
    static void TearDownTestSuite()
    {
        /* Keep the once-initialized plugin alive for gtest_repeat and subsequent suites. */
        VirtualAppsPolicyE2ETest::TearDownTestSuite();
    }

protected:
    void SetUp() override
    {
        DisallowedRunningAppsInstallRecovery::GetInstance().WaitUntilIdle();
        VirtualAppsPolicyE2ETest::SetUp();
        ClearRunningPolicies();
        auto pluginManager = PluginManager::GetInstance();
        auto codeIt = pluginManager->pluginsCode_.find(EdmInterfaceCode::DISALLOWED_RUNNING_APPS);
        if (codeIt != pluginManager->pluginsCode_.end()) {
            previousPluginByCode_ = codeIt->second;
        }
        auto nameIt = pluginManager->pluginsName_.find(RUNNING_POLICY);
        if (nameIt != pluginManager->pluginsName_.end()) {
            previousPluginByName_ = nameIt->second;
        }
        auto extensionIt = pluginManager->extensionPluginMap_.find(EdmInterfaceCode::DISALLOWED_RUNNING_APPS);
        hadExtensionMapEntry_ = extensionIt != pluginManager->extensionPluginMap_.end();
        if (hadExtensionMapEntry_) {
            previousExtensionCode_ = extensionIt->second;
        }
        auto strategyIt = pluginManager->executeStrategyMap_.find(EdmInterfaceCode::DISALLOWED_RUNNING_APPS);
        hadStrategyMapEntry_ = strategyIt != pluginManager->executeStrategyMap_.end();
        if (hadStrategyMapEntry_) {
            previousStrategyType_ = strategyIt->second;
        }

        activePlugin_ = previousPluginByCode_ != nullptr ? previousPluginByCode_ :
            DisallowedRunningAppsPlugin::GetPlugin();
        ASSERT_NE(activePlugin_, nullptr);
        previousExtension_ = activePlugin_->GetExtensionPlugin();
        previousStrategy_ = activePlugin_->GetExecuteStrategy();
        activePlugin_->ResetExtensionPlugin();
        activePlugin_->SetExecuteStrategy(std::make_shared<SingleExecuteStrategy>());
        pluginManager->extensionPluginMap_.erase(EdmInterfaceCode::DISALLOWED_RUNNING_APPS);
        pluginManager->executeStrategyMap_.erase(EdmInterfaceCode::DISALLOWED_RUNNING_APPS);
        ASSERT_TRUE(pluginManager->AddPlugin(activePlugin_));
        ASSERT_EQ(pluginManager->pluginsCode_[EdmInterfaceCode::DISALLOWED_RUNNING_APPS], activePlugin_);
        ASSERT_EQ(pluginManager->pluginsName_[RUNNING_POLICY], activePlugin_);
        DisallowedRunningAppsInstallRecovery::GetInstance().SetOsAccountMgrProvider(
            [this]() { return edmMgr_->GetOsAccountMgr(); });
    }

    void TearDown() override
    {
        DisallowedRunningAppsInstallRecovery::GetInstance().Stop();
        ClearRunningPolicies();
        auto pluginManager = PluginManager::GetInstance();
        if (activePlugin_ != nullptr) {
            activePlugin_->SetExtensionPlugin(previousExtension_);
            activePlugin_->SetExecuteStrategy(previousStrategy_);
        }
        RestorePluginRegistry(pluginManager);
        VirtualAppsPolicyE2ETest::TearDown();
    }

    void RestorePluginRegistry(const std::shared_ptr<PluginManager> &pluginManager)
    {
        uint32_t code = EdmInterfaceCode::DISALLOWED_RUNNING_APPS;
        if (previousPluginByCode_ == nullptr) {
            pluginManager->pluginsCode_.erase(code);
        } else {
            pluginManager->pluginsCode_[code] = previousPluginByCode_;
        }
        if (previousPluginByName_ == nullptr) {
            pluginManager->pluginsName_.erase(RUNNING_POLICY);
        } else {
            pluginManager->pluginsName_[RUNNING_POLICY] = previousPluginByName_;
        }
        if (hadExtensionMapEntry_) {
            pluginManager->extensionPluginMap_[code] = previousExtensionCode_;
        } else {
            pluginManager->extensionPluginMap_.erase(code);
        }
        if (hadStrategyMapEntry_) {
            pluginManager->executeStrategyMap_[code] = previousStrategyType_;
        } else {
            pluginManager->executeStrategyMap_.erase(code);
        }
    }

    void ClearRunningPolicies()
    {
        if (policyMgr_ == nullptr) {
            return;
        }
        for (int32_t userId : {RUNNING_USER_100, RUNNING_USER_101}) {
            for (const auto &admin : {E2E_ADMIN_A, E2E_ADMIN_B}) {
                EXPECT_EQ(policyMgr_->SetPolicy(admin, RUNNING_POLICY, "", "", userId), ERR_OK);
            }
            EXPECT_EQ(policyMgr_->SetPolicy("", RUNNING_POLICY, "", "", userId), ERR_OK);
        }
    }

    void ExpectAdminPolicyAbsent(const std::string &admin, int32_t userId)
    {
        std::string policyValue;
        EXPECT_EQ(policyMgr_->GetPolicy(admin, RUNNING_POLICY, policyValue, userId), ERR_EDM_POLICY_NOT_FIND);
    }

    void ExpectMergedPolicyAbsent(int32_t userId)
    {
        std::string policyValue;
        EXPECT_EQ(policyMgr_->GetPolicy("", RUNNING_POLICY, policyValue, userId), ERR_EDM_POLICY_NOT_FIND);
    }

    std::vector<std::string> ReadMergedRunningApps(int32_t userId)
    {
        std::vector<std::string> apps;
        std::string policyValue;
        if (SUCCEEDED(policyMgr_->GetPolicy("", RUNNING_POLICY, policyValue, userId)) && !policyValue.empty()) {
            ArrayStringSerializer::GetInstance()->Deserialize(policyValue, apps);
        }
        return apps;
    }

    std::shared_ptr<RunningAppsExtensionSimulator> InstallRunningAppsExtension()
    {
        auto extension = std::make_shared<RunningAppsExtensionSimulator>();
        activePlugin_->SetExtensionPlugin(extension);
        activePlugin_->SetExecuteStrategy(std::make_shared<ReplaceExecuteStrategy>());
        return extension;
    }

    void DispatchRunningBundleAdded(const EventFwk::CommonEventData &data)
    {
        DisallowedRunningAppsInstallRecovery::GetInstance().OnBundleAddedEvent(data);
        DisallowedRunningAppsInstallRecovery::GetInstance().WaitUntilIdle();
    }

    ErrCode ChangeRunningAppsViaService(FuncOperateType operateType, const std::vector<std::string> &input,
        int32_t userId)
    {
        MessageParcel data;
        MessageParcel reply;
        data.WriteStringVector(input);
        return edmMgr_->HandleDevicePolicyNew(POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(operateType),
            EdmInterfaceCode::DISALLOWED_RUNNING_APPS), data, reply, userId);
    }

    void RemoveRunningAdmin(const std::string &admin, int32_t userId)
    {
        std::string policyValue = SerializeApps(ReadApps(admin, RUNNING_POLICY, userId));
        ASSERT_EQ(PluginManager::GetInstance()->RemoveAdminItem(admin, RUNNING_POLICY, policyValue, userId), ERR_OK);
    }

private:
    std::shared_ptr<IPlugin> previousPluginByCode_;
    std::shared_ptr<IPlugin> previousPluginByName_;
    std::shared_ptr<IPlugin> activePlugin_;
    std::shared_ptr<IPlugin> previousExtension_;
    std::shared_ptr<IPluginExecuteStrategy> previousStrategy_;
    uint32_t previousExtensionCode_ = 0;
    ExecuteStrategy previousStrategyType_ = ExecuteStrategy::SINGLE;
    bool hadExtensionMapEntry_ = false;
    bool hadStrategyMapEntry_ = false;
};

/**
 * @tc.name: RunningAppsEmptyAndUnionQueryTest
 * @tc.desc: AC-1.1/AC-1.2/AC-3.2/AC-3.5: empty query and real ALL query return the expected union.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsEmptyAndUnionQueryTest, TestSize.Level1)
{
    std::vector<std::string> apps;
    ASSERT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::ALL), true, apps, RUNNING_USER_100), ERR_OK);
    EXPECT_TRUE(apps.empty());

    EXPECT_CALL(*bundleMgrMock_, GetNameForUid)
        .WillOnce(DoAll(SetArgReferee<1>(E2E_ADMIN_A), Return(ERR_OK))) // First SET: resolve the caller.
        .WillOnce(DoAll(SetArgReferee<1>(E2E_ADMIN_A), Return(ERR_OK))) // First SET: check the same caller UID.
        .WillOnce(DoAll(SetArgReferee<1>(E2E_ADMIN_B), Return(ERR_OK))) // Second SET: resolve admin B.
        .WillOnce(DoAll(SetArgReferee<1>(E2E_ADMIN_B), Return(ERR_OK))) // Second SET: check admin B's UID.
        .WillRepeatedly(DoAll(SetArgReferee<1>(E2E_ADMIN_A), Return(ERR_OK)));
    ASSERT_EQ(ChangeRunningAppsViaService(FuncOperateType::SET, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    ASSERT_EQ(ChangeRunningAppsViaService(FuncOperateType::SET, {RUNNING_APP_X, RUNNING_APP_Y},
        RUNNING_USER_100), ERR_OK);
    apps.clear();
    ASSERT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::ALL), true, apps, RUNNING_USER_100), ERR_OK);
    EXPECT_EQ(SortedUnique(apps), SortedUnique({RUNNING_APP_X, RUNNING_APP_Y}));
    EXPECT_EQ(apps.size(), 2U);
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_X});
    EXPECT_EQ(SortedUnique(ReadApps(E2E_ADMIN_B, RUNNING_POLICY, RUNNING_USER_100)),
        SortedUnique({RUNNING_APP_X, RUNNING_APP_Y}));
}

/**
 * @tc.name: RunningAppsMultiAccountIsolationTest
 * @tc.desc: AC-3.6/AD-08: two accounts keep independent lists and removal is account-scoped.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsMultiAccountIsolationTest, TestSize.Level1)
{
    ASSERT_EQ(ChangeRunningAppsViaService(FuncOperateType::SET, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    ASSERT_EQ(ChangeRunningAppsViaService(FuncOperateType::SET, {RUNNING_APP_Y}, RUNNING_USER_101), ERR_OK);
    std::vector<std::string> apps100;
    std::vector<std::string> apps101;
    ASSERT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::ALL), true, apps100, RUNNING_USER_100), ERR_OK);
    ASSERT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::ALL), true, apps101, RUNNING_USER_101), ERR_OK);
    EXPECT_EQ(apps100, std::vector<std::string>{RUNNING_APP_X});
    EXPECT_EQ(apps101, std::vector<std::string>{RUNNING_APP_Y});

    ASSERT_EQ(ChangeRunningAppsViaService(FuncOperateType::REMOVE, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    ExpectAdminPolicyAbsent(E2E_ADMIN_A, RUNNING_USER_100);
    apps100.clear();
    apps101.clear();
    ASSERT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::ALL), true, apps100, RUNNING_USER_100), ERR_OK);
    ASSERT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::ALL), true, apps101, RUNNING_USER_101), ERR_OK);
    EXPECT_TRUE(apps100.empty());
    EXPECT_EQ(apps101, std::vector<std::string>{RUNNING_APP_Y});
}

/**
 * @tc.name: RunningAppsAdminRemoveConvergenceTest
 * @tc.desc: AC-2.4: removing admin A preserves the union still owned by admin B.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsAdminRemoveConvergenceTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X, RUNNING_APP_Z},
        {RUNNING_APP_X, RUNNING_APP_Z}, RUNNING_USER_100), ERR_OK);
    ASSERT_EQ(StoreApps(E2E_ADMIN_B, RUNNING_POLICY, {RUNNING_APP_X, RUNNING_APP_Y},
        {RUNNING_APP_X, RUNNING_APP_Y, RUNNING_APP_Z}, RUNNING_USER_100), ERR_OK);
    RemoveRunningAdmin(E2E_ADMIN_A, RUNNING_USER_100);
    ExpectAdminPolicyAbsent(E2E_ADMIN_A, RUNNING_USER_100);
    std::vector<std::string> apps;
    ASSERT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::ALL), true, apps, RUNNING_USER_100), ERR_OK);
    EXPECT_EQ(SortedUnique(apps), SortedUnique({RUNNING_APP_X, RUNNING_APP_Y}));
    EXPECT_EQ(apps.size(), 2U);
}

/**
 * @tc.name: RunningAppsInvalidAccountTest
 * @tc.desc: AC-1.6/AC-2.5/AC-3.4: GET, SET and REMOVE reject a nonexistent account with 9200006.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInvalidAccountTest, TestSize.Level1)
{
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists(RUNNING_INVALID_USER, _))
        .WillRepeatedly(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));
    std::vector<std::string> apps;
    EXPECT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::ALL), true, apps, RUNNING_INVALID_USER), EdmReturnErrCode::UID_INVALID);
    MessageParcel reply;
    MessageParcel setData;
    setData.WriteStringVector(std::vector<std::string>{RUNNING_APP_X});
    EXPECT_EQ(edmMgr_->HandleDevicePolicyNew(POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS), setData, reply, RUNNING_INVALID_USER),
        EdmReturnErrCode::UID_INVALID);
    MessageParcel removeData;
    removeData.WriteStringVector(std::vector<std::string>{RUNNING_APP_X});
    EXPECT_EQ(edmMgr_->HandleDevicePolicyNew(POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE),
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS), removeData, reply, RUNNING_INVALID_USER),
        EdmReturnErrCode::UID_INVALID);
}

/**
 * @tc.name: RunningAppsAdminInactiveTest
 * @tc.desc: AC-1.5/AC-2.5/AC-3.4: non-admin callers are rejected with 9200001 on GET/SET/REMOVE.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsAdminInactiveTest, TestSize.Level1)
{
    std::vector<std::string> apps;
    EXPECT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::SELF), true, apps, RUNNING_USER_100), EdmReturnErrCode::ADMIN_INACTIVE);
    EXPECT_EQ(edmMgr_->CheckHandleDevicePolicyNewPermission(POLICY_FUNC_CODE_NEW(
        static_cast<uint32_t>(FuncOperateType::SET), EdmInterfaceCode::DISALLOWED_RUNNING_APPS),
        E2E_CALLER_NOT_ADMIN, RUNNING_POLICY, RUNNING_USER_100), EdmReturnErrCode::ADMIN_INACTIVE);
    EXPECT_EQ(edmMgr_->CheckHandleDevicePolicyNewPermission(POLICY_FUNC_CODE_NEW(
        static_cast<uint32_t>(FuncOperateType::REMOVE), EdmInterfaceCode::DISALLOWED_RUNNING_APPS),
        E2E_CALLER_NOT_ADMIN, RUNNING_POLICY, RUNNING_USER_100), EdmReturnErrCode::ADMIN_INACTIVE);
}

/**
 * @tc.name: RunningAppsPermissionAndPolicyAuthorizationTest
 * @tc.desc: AC-1.5/AC-2.5/AC-3.4: missing system permission returns 201; unauthorized policy returns 9200002.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsPermissionAndPolicyAuthorizationTest, TestSize.Level1)
{
    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(E2E_VIRTUAL_PERMISSION)))
        .WillRepeatedly(Return(false));
    std::vector<std::string> apps;
    EXPECT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::ALL), true, apps, RUNNING_USER_100), EdmReturnErrCode::PERMISSION_DENIED);
    auto admin = AdminManager::GetInstance()->GetAdminByPkgName(E2E_ADMIN_A, RUNNING_USER_100);
    ASSERT_NE(admin, nullptr);
    EXPECT_EQ(permissionCheckerMock_->CheckHandlePolicyPermission(FuncOperateType::SET, admin, RUNNING_POLICY,
        E2E_VIRTUAL_PERMISSION, RUNNING_USER_100), EdmReturnErrCode::PERMISSION_DENIED);
    EXPECT_EQ(permissionCheckerMock_->CheckHandlePolicyPermission(FuncOperateType::REMOVE, admin, RUNNING_POLICY,
        E2E_VIRTUAL_PERMISSION, RUNNING_USER_100), EdmReturnErrCode::PERMISSION_DENIED);

    EXPECT_CALL(*accessTokenMgrMock_, VerifyCallingPermission(_, StrEq(E2E_VIRTUAL_PERMISSION)))
        .WillRepeatedly(Return(true));
    EXPECT_CALL(*bundleMgrMock_, GetNameForUid).WillRepeatedly(DoAll(SetArgReferee<1>(E2E_ADMIN_BYOD),
        Return(ERR_OK)));
    auto allowedByodAdmin = MakeByodAdmin(E2E_ADMIN_BYOD, {RUNNING_POLICY});
    EXPECT_EQ(permissionCheckerMock_->CheckHandlePolicyPermission(FuncOperateType::SET, allowedByodAdmin,
        RUNNING_POLICY, E2E_VIRTUAL_PERMISSION, RUNNING_USER_100), ERR_OK);
    auto byodAdmin = MakeByodAdmin(E2E_ADMIN_BYOD, {PolicyName::POLICY_ALLOWED_INSTALL_APPS});
    EXPECT_EQ(permissionCheckerMock_->CheckHandlePolicyPermission(FuncOperateType::SET, byodAdmin, RUNNING_POLICY,
        E2E_VIRTUAL_PERMISSION, RUNNING_USER_100), EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED);
}

/**
 * @tc.name: RunningAppsInstallReplaySingleAdminSuccessTest
 * @tc.desc: T1: a matching BUNDLE_ADDED replays one single-item SET through the extension;
 *           SELF and merged data stay unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallReplaySingleAdminSuccessTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
    auto calls = extension->GetCalls();
    ASSERT_EQ(calls.size(), 1U);
    EXPECT_EQ(calls[0].funcCode, POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS));
    EXPECT_EQ(calls[0].userId, RUNNING_USER_100);
    EXPECT_TRUE(calls[0].readOk);
    EXPECT_EQ(calls[0].bundles, std::vector<std::string>{RUNNING_APP_X});
    EXPECT_EQ(calls[0].remainingBytes, 0U);
    EXPECT_TRUE(calls[0].inputPolicyData.empty());
    EXPECT_TRUE(calls[0].inputMergePolicyData.empty());
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_X});
    EXPECT_EQ(ReadMergedRunningApps(RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_X});
    std::vector<std::string> queried;
    ASSERT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::ALL), true, queried, RUNNING_USER_100), ERR_OK);
    EXPECT_EQ(queried, std::vector<std::string>{RUNNING_APP_X});
}

/**
 * @tc.name: RunningAppsInstallReplayMultiAdminSingleCallTest
 * @tc.desc: T2: merged list hit across multiple MDMs replays exactly once, not per admin.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallReplayMultiAdminSingleCallTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    ASSERT_EQ(StoreApps(E2E_ADMIN_B, RUNNING_POLICY, {RUNNING_APP_X, RUNNING_APP_Y},
        {RUNNING_APP_X, RUNNING_APP_Y}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
    auto calls = extension->GetCalls();
    ASSERT_EQ(calls.size(), 1U);
    EXPECT_EQ(calls[0].bundles, std::vector<std::string>{RUNNING_APP_X});
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_X});
    EXPECT_EQ(ReadApps(E2E_ADMIN_B, RUNNING_POLICY, RUNNING_USER_100),
        (std::vector<std::string>{RUNNING_APP_X, RUNNING_APP_Y}));
    EXPECT_EQ(SortedUnique(ReadMergedRunningApps(RUNNING_USER_100)),
        SortedUnique({RUNNING_APP_X, RUNNING_APP_Y}));
}

/**
 * @tc.name: RunningAppsInstallReplayAccountIsolationTest
 * @tc.desc: T3: only the event account list is checked and replayed; another account is untouched.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallReplayAccountIsolationTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_Y}, {RUNNING_APP_Y}, RUNNING_USER_101), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
    auto calls = extension->GetCalls();
    ASSERT_EQ(calls.size(), 1U);
    EXPECT_EQ(calls[0].userId, RUNNING_USER_100);
    EXPECT_EQ(calls[0].bundles, std::vector<std::string>{RUNNING_APP_X});
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_X});
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_101), std::vector<std::string>{RUNNING_APP_Y});
    EXPECT_EQ(ReadMergedRunningApps(RUNNING_USER_101), std::vector<std::string>{RUNNING_APP_Y});
}

/**
 * @tc.name: RunningAppsInstallReplayAppIndexIgnoredTest
 * @tc.desc: T4: appIndex > 0 is not filtered out and causes no extra request field.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallReplayAppIndexIgnoredTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100, true, 5, true));
    auto calls = extension->GetCalls();
    ASSERT_EQ(calls.size(), 1U);
    EXPECT_EQ(calls[0].bundles, std::vector<std::string>{RUNNING_APP_X});
    EXPECT_EQ(calls[0].remainingBytes, 0U);
    EXPECT_EQ(calls[0].userId, RUNNING_USER_100);
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_X});
}

/**
 * @tc.name: RunningAppsBundleUpdatedDoesNotReplayTest
 * @tc.desc: T5: BUNDLE_UPDATED handler does not invoke replay or write storage.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsBundleUpdatedDoesNotReplayTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    auto failingStore = std::make_shared<FailingWriteRdbStore>(EdmRdbDataManager::rdbStore_);
    {
        ScopedRdbStoreReplace replaceStore(failingStore);
        edmMgr_->OnCommonEventPackageChanged(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
        DisallowedRunningAppsInstallRecovery::GetInstance().WaitUntilIdle();
        EXPECT_EQ(extension->GetCallCount(), 0U);
        EXPECT_EQ(failingStore->GetWriteAttempts(), 0);
    }
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_X});
}

/**
 * @tc.name: RunningAppsInstallNotInMergedListTest
 * @tc.desc: T6: package absent from merged list does not invoke the extension or write storage.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallNotInMergedListTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_Y}, {RUNNING_APP_Y}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    auto failingStore = std::make_shared<FailingWriteRdbStore>(EdmRdbDataManager::rdbStore_);
    {
        ScopedRdbStoreReplace replaceStore(failingStore);
        DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
        EXPECT_EQ(extension->GetCallCount(), 0U);
        EXPECT_EQ(failingStore->GetWriteAttempts(), 0);
    }
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_Y});
    EXPECT_EQ(ReadMergedRunningApps(RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_Y});
}

/**
 * @tc.name: RunningAppsInstallReplayFailureCleansAllAdminsTest
 * @tc.desc: T7: failed replay is not retried and removes the package from every admin SELF list and the merged list.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallReplayFailureCleansAllAdminsTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X, RUNNING_APP_Y},
        {RUNNING_APP_X, RUNNING_APP_Y}, RUNNING_USER_100), ERR_OK);
    ASSERT_EQ(StoreApps(E2E_ADMIN_B, RUNNING_POLICY, {RUNNING_APP_X, RUNNING_APP_Z},
        {RUNNING_APP_X, RUNNING_APP_Y, RUNNING_APP_Z}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    extension->SetResultMode(RunningAppsExtensionSimulator::ResultMode::FAIL);
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
    EXPECT_EQ(extension->GetCallCount(), 1U);
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_Y});
    EXPECT_EQ(ReadApps(E2E_ADMIN_B, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_Z});
    EXPECT_EQ(SortedUnique(ReadMergedRunningApps(RUNNING_USER_100)), SortedUnique({RUNNING_APP_Y, RUNNING_APP_Z}));
    std::vector<std::string> queried;
    ASSERT_EQ(QueryViaService(EdmInterfaceCode::DISALLOWED_RUNNING_APPS,
        static_cast<int32_t>(QueryPolicy::ALL), true, queried, RUNNING_USER_100), ERR_OK);
    EXPECT_EQ(SortedUnique(queried), SortedUnique({RUNNING_APP_Y, RUNNING_APP_Z}));
}

/**
 * @tc.name: RunningAppsInstallReplayFailureCleanupEdgeStatesTest
 * @tc.desc: Failed replay removes an emptied admin SELF policy and can clear a stale merged-only entry.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallReplayFailureCleanupEdgeStatesTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    extension->SetResultMode(RunningAppsExtensionSimulator::ResultMode::FAIL);
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
    EXPECT_EQ(extension->GetCallCount(), 1U);
    ExpectAdminPolicyAbsent(E2E_ADMIN_A, RUNNING_USER_100);
    ExpectMergedPolicyAbsent(RUNNING_USER_100);

    ASSERT_EQ(policyMgr_->SetPolicy("", RUNNING_POLICY, "", SerializeApps({RUNNING_APP_X}), RUNNING_USER_100), ERR_OK);
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
    EXPECT_EQ(extension->GetCallCount(), 2U);
    ExpectMergedPolicyAbsent(RUNNING_USER_100);
}

/**
 * @tc.name: RunningAppsInstallDuplicateEventsMergeTest
 * @tc.desc: T8: duplicate events for the running task key are merged; a later event is processed again.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallDuplicateEventsMergeTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X, RUNNING_APP_Y},
        {RUNNING_APP_X, RUNNING_APP_Y}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    auto eventX = MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100);
    extension->BlockNextCall();
    DisallowedRunningAppsInstallRecovery::GetInstance().OnBundleAddedEvent(eventX);
    bool blocked = extension->WaitUntilBlocked();
    if (!blocked) {
        extension->ReleaseBlock();
        DisallowedRunningAppsInstallRecovery::GetInstance().WaitUntilIdle();
    }
    ASSERT_TRUE(blocked);
    DisallowedRunningAppsInstallRecovery::GetInstance().OnBundleAddedEvent(eventX);
    DisallowedRunningAppsInstallRecovery::GetInstance().OnBundleAddedEvent(eventX);
    EXPECT_EQ(extension->GetCallCount(), 1U);
    extension->ReleaseBlock();
    DisallowedRunningAppsInstallRecovery::GetInstance().WaitUntilIdle();
    EXPECT_EQ(extension->GetCallCount(), 1U);

    DispatchRunningBundleAdded(eventX);
    EXPECT_EQ(extension->GetCallCount(), 2U);

    extension->BlockNextCall();
    DisallowedRunningAppsInstallRecovery::GetInstance().OnBundleAddedEvent(eventX);
    blocked = extension->WaitUntilBlocked();
    if (!blocked) {
        extension->ReleaseBlock();
        DisallowedRunningAppsInstallRecovery::GetInstance().WaitUntilIdle();
    }
    ASSERT_TRUE(blocked);
    EXPECT_EQ(extension->GetCallCount(), 3U);
    DisallowedRunningAppsInstallRecovery::GetInstance().OnBundleAddedEvent(eventX);
    DisallowedRunningAppsInstallRecovery::GetInstance().OnBundleAddedEvent(
        MakeBundleAddedEvent(RUNNING_APP_Y, "", RUNNING_USER_100));
    EXPECT_EQ(extension->GetCallCount(), 3U);
    extension->ReleaseBlock();
    DisallowedRunningAppsInstallRecovery::GetInstance().WaitUntilIdle();
    auto calls = extension->GetCalls();
    ASSERT_EQ(calls.size(), 4U);
    EXPECT_EQ(calls[3].bundles, std::vector<std::string>{RUNNING_APP_Y});
}

/**
 * @tc.name: RunningAppsInstallReplayCancelledAfterRemoveTest
 * @tc.desc: T9: replay rechecks the merged list under lock and cancels when a normal remove
 *           or admin removal cleared it.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallReplayCancelledAfterRemoveTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X, RUNNING_APP_Y},
        {RUNNING_APP_X, RUNNING_APP_Y}, RUNNING_USER_100), ERR_OK);
    ASSERT_EQ(ChangeRunningAppsViaService(FuncOperateType::REMOVE, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    EXPECT_EQ(DisallowedRunningAppsInstallRecovery::GetInstance().ReplayOnInstall(
        RUNNING_APP_X, RUNNING_USER_100), ERR_OK);
    EXPECT_EQ(extension->GetCallCount(), 0U);
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_Y});
    EXPECT_EQ(ReadMergedRunningApps(RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_Y});

    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    RemoveRunningAdmin(E2E_ADMIN_A, RUNNING_USER_100);
    ExpectAdminPolicyAbsent(E2E_ADMIN_A, RUNNING_USER_100);
    ExpectMergedPolicyAbsent(RUNNING_USER_100);
    EXPECT_EQ(DisallowedRunningAppsInstallRecovery::GetInstance().ReplayOnInstall(
        RUNNING_APP_X, RUNNING_USER_100), ERR_OK);
    EXPECT_EQ(extension->GetCallCount(), 0U);
}

/**
 * @tc.name: RunningAppsInstallReplaySerializesWithAdminRemoveTest
 * @tc.desc: T10: replay and admin removal use the same policy group lock; an in-flight replay never overwrites remove.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallReplaySerializesWithAdminRemoveTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    extension->BlockNextCall();
    DisallowedRunningAppsInstallRecovery::GetInstance().OnBundleAddedEvent(
        MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
    bool blocked = extension->WaitUntilBlocked();
    if (!blocked) {
        extension->ReleaseBlock();
        DisallowedRunningAppsInstallRecovery::GetInstance().WaitUntilIdle();
    }
    ASSERT_TRUE(blocked);

    std::atomic<bool> started {false};
    std::atomic<bool> done {false};
    ErrCode removeRet = ERR_EDM_HANDLE_POLICY_FAILED;
    std::thread removeThread([&started, &done, &removeRet]() {
        started.store(true);
        removeRet = PluginManager::GetInstance()->RemoveAdminItem(E2E_ADMIN_A, RUNNING_POLICY,
            SerializeApps({RUNNING_APP_X}), RUNNING_USER_100);
        done.store(true);
    });
    while (!started.load()) {
        std::this_thread::yield();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(done.load());
    extension->ReleaseBlock();
    removeThread.join();
    DisallowedRunningAppsInstallRecovery::GetInstance().WaitUntilIdle();
    EXPECT_EQ(removeRet, ERR_OK);
    EXPECT_EQ(extension->GetCallCount(), 1U);
    ExpectAdminPolicyAbsent(E2E_ADMIN_A, RUNNING_USER_100);
    ExpectMergedPolicyAbsent(RUNNING_USER_100);
}

/**
 * @tc.name: RunningAppsInstallCleanupWriteFailureNoRetryTest
 * @tc.desc: T11: when cleanup storage write fails, it logs and stops without retrying or touching another admin.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallCleanupWriteFailureNoRetryTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    ASSERT_EQ(StoreApps(E2E_ADMIN_B, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    extension->SetResultMode(RunningAppsExtensionSimulator::ResultMode::FAIL);
    auto failingStore = std::make_shared<FailingWriteRdbStore>(EdmRdbDataManager::rdbStore_);
    {
        ScopedRdbStoreReplace replaceStore(failingStore);
        DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
        EXPECT_EQ(extension->GetCallCount(), 1U);
        int attempts = failingStore->GetWriteAttempts();
        EXPECT_EQ(attempts, 2);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        EXPECT_EQ(failingStore->GetWriteAttempts(), attempts);
        EXPECT_EQ(extension->GetCallCount(), 1U);
        EXPECT_EQ(ReadMergedRunningApps(RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_X});
    }
}

/**
 * @tc.name: RunningAppsInstallCleanupCombinedWriteFailureStopsTest
 * @tc.desc: T11b: a combined-policy write failure stops cleanup even when the first admin write succeeds.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallCleanupCombinedWriteFailureStopsTest, TestSize.Level1)
{
    ASSERT_LT(E2E_ADMIN_A, E2E_ADMIN_B);
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    ASSERT_EQ(StoreApps(E2E_ADMIN_B, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    extension->SetResultMode(RunningAppsExtensionSimulator::ResultMode::FAIL);
    auto failingStore = std::make_shared<FailingWriteRdbStore>(EdmRdbDataManager::rdbStore_,
        FailingWriteRdbStore::FailMode::COMBINED_ONLY);
    {
        ScopedRdbStoreReplace replaceStore(failingStore);
        DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
        EXPECT_EQ(extension->GetCallCount(), 1U);
        EXPECT_EQ(failingStore->GetWriteAttempts(), 1);
        ExpectAdminPolicyAbsent(E2E_ADMIN_A, RUNNING_USER_100);
        EXPECT_EQ(ReadApps(E2E_ADMIN_B, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_X});
        EXPECT_EQ(ReadMergedRunningApps(RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_X});
    }
}

/**
 * @tc.name: RunningAppsInstallReplaySuccessWithoutBundleCleansTest
 * @tc.desc: T12: an extension that returns success without the target bundle is treated as failure and cleaned up.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallReplaySuccessWithoutBundleCleansTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X, RUNNING_APP_Y},
        {RUNNING_APP_X, RUNNING_APP_Y}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    extension->SetResultMode(RunningAppsExtensionSimulator::ResultMode::SUCCESS_WITHOUT_BUNDLE);
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
    EXPECT_EQ(extension->GetCallCount(), 1U);
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_Y});
    EXPECT_EQ(ReadMergedRunningApps(RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_Y});
}

/**
 * @tc.name: RunningAppsInstallEventValidationAndFallbackTest
 * @tc.desc: Invalid events are ignored before enqueue; empty element bundle falls back to want bundleName parameter.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallEventValidationAndFallbackTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists(RUNNING_INVALID_USER, _))
        .WillRepeatedly(DoAll(SetArgReferee<1>(false), Return(ERR_OK)));
    EXPECT_CALL(*osAccountMgrMock_, IsOsAccountExists(RUNNING_ACCOUNT_ERROR_USER, _))
        .WillRepeatedly(DoAll(SetArgReferee<1>(true), Return(ERR_EDM_OPERATE_PARCEL)));
    auto extension = InstallRunningAppsExtension();
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", 0, false));
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", -1, true));
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", -5, true));
    DispatchRunningBundleAdded(MakeBundleAddedEvent("", "", RUNNING_USER_100, true));
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_INVALID_USER, true));
    DispatchRunningBundleAdded(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_ACCOUNT_ERROR_USER, true));
    EXPECT_EQ(extension->GetCallCount(), 0U);

    DispatchRunningBundleAdded(MakeBundleAddedEvent("", RUNNING_APP_X, RUNNING_USER_100, true));
    auto calls = extension->GetCalls();
    ASSERT_EQ(calls.size(), 1U);
    EXPECT_EQ(calls[0].bundles, std::vector<std::string>{RUNNING_APP_X});
}

/**
 * @tc.name: RunningAppsNoStartupReconciliationTest
 * @tc.desc: T13: tasks are in-memory and event-driven only; merely having a persisted policy triggers no replay.
 *           In-process restart cannot be simulated; this verifies the absence of startup/BMS-ready reconciliation.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsNoStartupReconciliationTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    auto &recovery = DisallowedRunningAppsInstallRecovery::GetInstance();
    recovery.WaitUntilIdle();
    EXPECT_EQ(extension->GetCallCount(), 0U);
    EXPECT_EQ(recovery.pendingTasks_, 0U);
    EXPECT_TRUE(recovery.activeKeys_.empty());
    EXPECT_EQ(ReadApps(E2E_ADMIN_A, RUNNING_POLICY, RUNNING_USER_100), std::vector<std::string>{RUNNING_APP_X});
}

/**
 * @tc.name: RunningAppsConflictGroupIsolationTest
 * @tc.desc: DISALLOWED_RUNNING_APPS uses a dedicated conflict group stripe rather than ConflictGroupId::NONE.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsConflictGroupIsolationTest, TestSize.Level1)
{
    int32_t groupId = ConflictGroupRegistry::GetInstance().GetConflictGroupId(
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS);
    EXPECT_EQ(groupId, static_cast<int32_t>(ConflictGroupId::GROUP_DISALLOWED_RUNNING_VIRTUAL_APPS));
    EXPECT_NE(groupId, static_cast<int32_t>(ConflictGroupId::NONE));
}

/**
 * @tc.name: RunningAppsInstallRecoveryStopDrainsAndIgnoresEventsTest
 * @tc.desc: Stop() cleanly drains active tasks and ignores subsequent events until restarted.
 * @tc.type: FUNC
 */
HWTEST_F(VirtualRunningAppsPolicyE2ETest, RunningAppsInstallRecoveryStopDrainsAndIgnoresEventsTest, TestSize.Level1)
{
    ASSERT_EQ(StoreApps(E2E_ADMIN_A, RUNNING_POLICY, {RUNNING_APP_X}, {RUNNING_APP_X}, RUNNING_USER_100), ERR_OK);
    auto extension = InstallRunningAppsExtension();
    auto &recovery = DisallowedRunningAppsInstallRecovery::GetInstance();
    recovery.Stop();
    recovery.OnBundleAddedEvent(MakeBundleAddedEvent(RUNNING_APP_X, "", RUNNING_USER_100));
    recovery.WaitUntilIdle();
    EXPECT_EQ(extension->GetCallCount(), 0U);
    EXPECT_EQ(recovery.pendingTasks_, 0U);
    EXPECT_TRUE(recovery.activeKeys_.empty());
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
