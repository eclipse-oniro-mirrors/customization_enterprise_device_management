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

#include <algorithm>

#include <gtest/gtest.h>

#include "device_policies_storage_rdb.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace EDM {
namespace TEST {
const std::string TEST_POLICY_NAME = "policyName";
const std::string TEST_POLICY_NAME2 = "policyName2";
const std::string TEST_POLICY_VALUE = "policyValue";
const std::string TEST_POLICY_VALUE2 = "policyValue2";
const std::string ADMIN_PACKAGENAME_ABLILITY = "com.edm.test.MainAbility";

namespace {
/*
 * QueryAllUserId is "SELECT DISTINCT user_id FROM device_admin_policies" with no WHERE clause, and
 * every suite in this binary shares the persistent EDM database, where user ids 100 and 101 together
 * with this admin name are also written by other suites. Asserting on the whole table (empty, or
 * exactly N rows) therefore measures everyone's leftovers rather than this suite's data. These ids
 * belong to this suite only, and SetUp/TearDown drop our own rows so an aborted run cannot leak them.
 */
const int32_t RDB_TEST_USER_ID = 9100;
const int32_t RDB_TEST_USER_ID_2 = 9101;

bool ContainsUserId(const std::vector<int32_t> &userIds, int32_t userId)
{
    return std::find(userIds.begin(), userIds.end(), userId) != std::end(userIds);
}
} // namespace

class DevicePoliciesStorageRdbTest : public testing::Test {
public:
    void SetUp() override
    {
        RemoveOwnRows();
    }

    void TearDown() override
    {
        RemoveOwnRows();
    }

private:
    void RemoveOwnRows()
    {
        std::shared_ptr<DevicePoliciesStorageRdb> devicePoliciesStorageRdb = DevicePoliciesStorageRdb::GetInstance();
        if (devicePoliciesStorageRdb == nullptr) {
            return;
        }
        for (const int32_t userId : {RDB_TEST_USER_ID, RDB_TEST_USER_ID_2}) {
            devicePoliciesStorageRdb->DeleteAdminPolicy(userId, ADMIN_PACKAGENAME_ABLILITY, TEST_POLICY_NAME);
            devicePoliciesStorageRdb->DeleteAdminPolicy(userId, ADMIN_PACKAGENAME_ABLILITY, TEST_POLICY_NAME2);
            devicePoliciesStorageRdb->DeleteCombinedPolicy(userId, TEST_POLICY_NAME);
            devicePoliciesStorageRdb->DeleteCombinedPolicy(userId, TEST_POLICY_NAME2);
        }
    }
};

/**
 * @tc.name: TestQueryAllUserIdWithoutPolicy
 * @tc.desc: Test DevicePoliciesStorageRdb::QueryAllUserId reports neither of the suite's user ids
 *           while no row of this suite is present.
 * @tc.type: FUNC
 */
HWTEST_F(DevicePoliciesStorageRdbTest, TestQueryAllUserIdWithoutPolicy, TestSize.Level1)
{
    std::shared_ptr<DevicePoliciesStorageRdb> devicePoliciesStorageRdb = DevicePoliciesStorageRdb::GetInstance();
    std::vector<int32_t> userIds;
    ASSERT_TRUE(devicePoliciesStorageRdb->QueryAllUserId(userIds));
    EXPECT_FALSE(ContainsUserId(userIds, RDB_TEST_USER_ID));
    EXPECT_FALSE(ContainsUserId(userIds, RDB_TEST_USER_ID_2));
}

/**
 * @tc.name: TestQueryAllUserIdWithPolicy
 * @tc.desc: Test DevicePoliciesStorageRdb::QueryAllUserId lists the user id once an admin policy row
 *           is inserted for it and drops it again once that row is deleted.
 * @tc.type: FUNC
 */
HWTEST_F(DevicePoliciesStorageRdbTest, TestQueryAllUserIdWithPolicy, TestSize.Level1)
{
    std::shared_ptr<DevicePoliciesStorageRdb> devicePoliciesStorageRdb = DevicePoliciesStorageRdb::GetInstance();
    bool ret = devicePoliciesStorageRdb->InsertAdminPolicy(RDB_TEST_USER_ID, ADMIN_PACKAGENAME_ABLILITY,
        TEST_POLICY_NAME, TEST_POLICY_VALUE);
    ASSERT_TRUE(ret);

    std::vector<int32_t> userIds;
    ASSERT_TRUE(devicePoliciesStorageRdb->QueryAllUserId(userIds));
    EXPECT_TRUE(ContainsUserId(userIds, RDB_TEST_USER_ID));
    EXPECT_FALSE(ContainsUserId(userIds, RDB_TEST_USER_ID_2));

    ret = devicePoliciesStorageRdb->DeleteAdminPolicy(RDB_TEST_USER_ID, ADMIN_PACKAGENAME_ABLILITY, TEST_POLICY_NAME);
    ASSERT_TRUE(ret);

    userIds.clear();
    ASSERT_TRUE(devicePoliciesStorageRdb->QueryAllUserId(userIds));
    EXPECT_FALSE(ContainsUserId(userIds, RDB_TEST_USER_ID));
}

/**
 * @tc.name: TestQueryAllUserIdWithMultiPolicy
 * @tc.desc: Test DevicePoliciesStorageRdb::QueryAllUserId is driven by the admin policy table only,
 *           so a combined policy row keeps no user id listed.
 * @tc.type: FUNC
 */
HWTEST_F(DevicePoliciesStorageRdbTest, TestQueryAllUserIdWithMultiPolicy, TestSize.Level1)
{
    std::shared_ptr<DevicePoliciesStorageRdb> devicePoliciesStorageRdb = DevicePoliciesStorageRdb::GetInstance();
    bool ret = devicePoliciesStorageRdb->InsertAdminPolicy(RDB_TEST_USER_ID, ADMIN_PACKAGENAME_ABLILITY,
        TEST_POLICY_NAME, TEST_POLICY_VALUE);
    ASSERT_TRUE(ret);
    ret = devicePoliciesStorageRdb->InsertCombinedPolicy(RDB_TEST_USER_ID, TEST_POLICY_NAME2, TEST_POLICY_VALUE2);
    ASSERT_TRUE(ret);

    std::vector<int32_t> userIds;
    ASSERT_TRUE(devicePoliciesStorageRdb->QueryAllUserId(userIds));
    EXPECT_TRUE(ContainsUserId(userIds, RDB_TEST_USER_ID));

    /*
     * The combined row lives in another table, so removing the admin policy row is what drops the id
     * from the query above. The combined row is then removed through DeleteCombinedPolicy, which is
     * the table it was written to; deleting it as an admin policy left it behind for every later run.
     */
    ret = devicePoliciesStorageRdb->DeleteAdminPolicy(RDB_TEST_USER_ID, ADMIN_PACKAGENAME_ABLILITY, TEST_POLICY_NAME);
    ASSERT_TRUE(ret);

    userIds.clear();
    ASSERT_TRUE(devicePoliciesStorageRdb->QueryAllUserId(userIds));
    EXPECT_FALSE(ContainsUserId(userIds, RDB_TEST_USER_ID));

    ret = devicePoliciesStorageRdb->DeleteCombinedPolicy(RDB_TEST_USER_ID, TEST_POLICY_NAME2);
    ASSERT_TRUE(ret);
}

/**
 * @tc.name: TestQueryAllUserIdWithMultiUserId
 * @tc.desc: Test DevicePoliciesStorageRdb::QueryAllUserId lists every user id that owns an admin
 *           policy row and drops each one as its row is deleted.
 * @tc.type: FUNC
 */
HWTEST_F(DevicePoliciesStorageRdbTest, TestQueryAllUserIdWithMultiUserId, TestSize.Level1)
{
    std::shared_ptr<DevicePoliciesStorageRdb> devicePoliciesStorageRdb = DevicePoliciesStorageRdb::GetInstance();
    bool ret = devicePoliciesStorageRdb->InsertAdminPolicy(RDB_TEST_USER_ID, ADMIN_PACKAGENAME_ABLILITY,
        TEST_POLICY_NAME, TEST_POLICY_VALUE);
    ASSERT_TRUE(ret);
    ret = devicePoliciesStorageRdb->InsertAdminPolicy(RDB_TEST_USER_ID_2, ADMIN_PACKAGENAME_ABLILITY,
        TEST_POLICY_NAME, TEST_POLICY_VALUE);
    ASSERT_TRUE(ret);

    std::vector<int32_t> userIds;
    ASSERT_TRUE(devicePoliciesStorageRdb->QueryAllUserId(userIds));
    EXPECT_TRUE(ContainsUserId(userIds, RDB_TEST_USER_ID));
    EXPECT_TRUE(ContainsUserId(userIds, RDB_TEST_USER_ID_2));

    ret = devicePoliciesStorageRdb->DeleteAdminPolicy(RDB_TEST_USER_ID, ADMIN_PACKAGENAME_ABLILITY, TEST_POLICY_NAME);
    ASSERT_TRUE(ret);

    ret = devicePoliciesStorageRdb->DeleteAdminPolicy(RDB_TEST_USER_ID_2, ADMIN_PACKAGENAME_ABLILITY,
        TEST_POLICY_NAME);
    ASSERT_TRUE(ret);

    userIds.clear();
    ASSERT_TRUE(devicePoliciesStorageRdb->QueryAllUserId(userIds));
    EXPECT_FALSE(ContainsUserId(userIds, RDB_TEST_USER_ID));
    EXPECT_FALSE(ContainsUserId(userIds, RDB_TEST_USER_ID_2));
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
