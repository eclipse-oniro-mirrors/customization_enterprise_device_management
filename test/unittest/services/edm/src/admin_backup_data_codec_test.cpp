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

#include "admin_backup_data_codec.h"
#include "admin_type.h"
#include "cJSON.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {

namespace {
RestoreSummary BuildSkippedRestoreSummary()
{
    RestoreSummary summary;
    summary.skipped = 1;
    summary.failed = 0;
    RestoreItem skippedItem;
    skippedItem.bundleName = "com.test.skipped.admin";
    skippedItem.expectType = "SDA";
    skippedItem.result = "SKIPPED";
    skippedItem.errorCode = static_cast<int32_t>(EdmReturnErrCode::BACKUP_ADMIN_STATE_INCONSISTENT);
    skippedItem.errorInfo = "admin state inconsistent";
    skippedItem.skipped = true;
    summary.details.push_back(skippedItem);
    return summary;
}

cJSON *FindResultInfoByType(cJSON *resultInfo, const std::string &typeName)
{
    cJSON *node = nullptr;
    cJSON_ArrayForEach(node, resultInfo)
    {
        cJSON *type = cJSON_GetObjectItem(node, "type");
        if (cJSON_IsString(type) && std::string(type->valuestring) == typeName) {
            return node;
        }
    }
    return nullptr;
}

void AssertSkippedInfo(cJSON *skippedInfo)
{
    ASSERT_NE(skippedInfo, nullptr);
    cJSON *skippedCode = cJSON_GetObjectItem(skippedInfo, "errorCode");
    ASSERT_TRUE(cJSON_IsString(skippedCode));
    ASSERT_STREQ(skippedCode->valuestring,
        std::to_string(EdmReturnErrCode::BACKUP_PARTIAL_FAILED).c_str());
    cJSON *skippedNum = cJSON_GetObjectItem(skippedInfo, "skippedCount");
    ASSERT_TRUE(cJSON_IsNumber(skippedNum));
    ASSERT_EQ(skippedNum->valueint, 1);
}

void AssertCountInfo(cJSON *countInfo)
{
    ASSERT_NE(countInfo, nullptr);
    cJSON *infos = cJSON_GetObjectItem(countInfo, "infos");
    ASSERT_TRUE(cJSON_IsArray(infos));
    cJSON *info = cJSON_GetArrayItem(infos, 0);
    ASSERT_NE(info, nullptr);
    cJSON *skippedCount = cJSON_GetObjectItem(info, "skippedCount");
    ASSERT_TRUE(cJSON_IsNumber(skippedCount));
    ASSERT_EQ(skippedCount->valueint, 1);
    cJSON *failDetails = cJSON_GetObjectItem(info, "details");
    ASSERT_TRUE(cJSON_IsArray(failDetails));
    ASSERT_EQ(cJSON_GetArraySize(failDetails), 0); // skipped 项不进入失败明细
}

void AssertDetailInfo(cJSON *detailInfo)
{
    ASSERT_NE(detailInfo, nullptr);
    cJSON *detailArr = cJSON_GetObjectItem(detailInfo, "details");
    ASSERT_TRUE(cJSON_IsArray(detailArr));
    ASSERT_EQ(cJSON_GetArraySize(detailArr), 1);
    cJSON *detailItem = cJSON_GetArrayItem(detailArr, 0);
    ASSERT_NE(detailItem, nullptr);
    cJSON *bundleName = cJSON_GetObjectItem(detailItem, "bundleName");
    ASSERT_TRUE(cJSON_IsString(bundleName));
    ASSERT_STREQ(bundleName->valuestring, "com.test.skipped.admin");
}
} // namespace

class AdminBackupDataCodecTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() {}
    void TearDown() {}
};

/**
 * @tc.name: SerializeDeserialize_001
 * @tc.desc: Verify serialize then deserialize round-trips the payload.
 * @tc.type: FUNC
 */
HWTEST_F(AdminBackupDataCodecTest, SerializeDeserialize_001, TestSize.Level1)
{
    BackupPayload payload;
    payload.version = CURRENT_BACKUP_PAYLOAD_VERSION;
    AdminBackupItem item;
    item.bundleName = "com.test.admin";
    item.abilityName = "TestAdminExtAbility";
    item.userId = 100;
    item.adminType = static_cast<int32_t>(AdminType::NORMAL);
    item.enableSource = 0; // DEPLOY
    item.isDebug = false;
    item.entName = "TestEnt";
    item.entDesc = "TestEntDesc";
    item.permissions = {"ohos.permission.1", "ohos.permission.2"};
    item.managedEvents = {1, 2};
    item.parentAdminName = "com.test.parent";
    item.accessiblePolicies = {"policy.a", "policy.b"};
    item.runningMode = 1;
    payload.admins.push_back(item);

    std::vector<uint8_t> bytes;
    ASSERT_TRUE(AdminBackupDataCodec::GetInstance()->Serialize(payload, bytes));
    ASSERT_FALSE(bytes.empty());

    BackupPayload out;
    ASSERT_TRUE(AdminBackupDataCodec::GetInstance()->Deserialize(bytes, out));
    ASSERT_EQ(out.version, CURRENT_BACKUP_PAYLOAD_VERSION);
    ASSERT_EQ(out.admins.size(), 1u);
    ASSERT_EQ(out.admins[0].bundleName, "com.test.admin");
    ASSERT_EQ(out.admins[0].abilityName, "TestAdminExtAbility");
    ASSERT_EQ(out.admins[0].userId, 100);
    ASSERT_EQ(out.admins[0].adminType, static_cast<int32_t>(AdminType::NORMAL));
    ASSERT_EQ(out.admins[0].enableSource, 0);
    ASSERT_FALSE(out.admins[0].isDebug);
    ASSERT_EQ(out.admins[0].entName, "TestEnt");
    ASSERT_EQ(out.admins[0].entDesc, "TestEntDesc");
    ASSERT_EQ(out.admins[0].permissions.size(), 2u);
    ASSERT_EQ(out.admins[0].permissions[0], "ohos.permission.1");
    ASSERT_EQ(out.admins[0].managedEvents.size(), 2u);
    ASSERT_EQ(out.admins[0].managedEvents[1], 2);
    ASSERT_EQ(out.admins[0].parentAdminName, "com.test.parent");
    ASSERT_EQ(out.admins[0].accessiblePolicies.size(), 2u);
    ASSERT_EQ(out.admins[0].runningMode, 1);
}

/**
 * @tc.name: Deserialize_MissingExtendedFields_001
 * @tc.desc: Deserialize a payload without extended fields succeeds; extended fields keep
 *           their default values.
 * @tc.type: FUNC
 */
HWTEST_F(AdminBackupDataCodecTest, Deserialize_MissingExtendedFields_001, TestSize.Level1)
{
    std::string json = R"({"version":1,"deviceId":"sn123","admins":[{"bundleName":"com.test.v1",)"
        R"("abilityName":"V1Ability","userId":100,"adminType":1,"enableSource":0,"isDebug":false}]})";
    std::vector<uint8_t> bytes(json.begin(), json.end());
    BackupPayload out;
    ASSERT_TRUE(AdminBackupDataCodec::GetInstance()->Deserialize(bytes, out));
    ASSERT_EQ(out.version, 1);
    ASSERT_EQ(out.admins.size(), 1u);
    ASSERT_EQ(out.admins[0].bundleName, "com.test.v1");
    ASSERT_EQ(out.admins[0].adminType, 1);
    ASSERT_TRUE(out.admins[0].entName.empty());
    ASSERT_TRUE(out.admins[0].permissions.empty());
    ASSERT_EQ(out.admins[0].runningMode, 0);
}

/**
 * @tc.name: AdminTypeToString_001
 * @tc.desc: Verify admin type to string mapping.
 * @tc.type: FUNC
 */
HWTEST_F(AdminBackupDataCodecTest, AdminTypeToString_001, TestSize.Level1)
{
    ASSERT_EQ(AdminBackupDataCodec::AdminTypeToString(static_cast<int32_t>(AdminType::ENT)), "SDA");
    ASSERT_EQ(AdminBackupDataCodec::AdminTypeToString(static_cast<int32_t>(AdminType::NORMAL)), "DA");
}

/**
 * @tc.name: SerializeBackupResult_001
 * @tc.desc: Verify backup result serialization.
 * @tc.type: FUNC
 */
HWTEST_F(AdminBackupDataCodecTest, SerializeBackupResult_001, TestSize.Level1)
{
    BackupResult result{0, "", 2};
    std::string json = AdminBackupDataCodec::GetInstance()->SerializeBackupResult(result);
    ASSERT_FALSE(json.empty());
}

/**
 * @tc.name: SerializeRestoreSummary_001
 * @tc.desc: Verify restore summary serialization.
 * @tc.type: FUNC
 */
HWTEST_F(AdminBackupDataCodecTest, SerializeRestoreSummary_001, TestSize.Level1)
{
    RestoreSummary summary;
    summary.succeeded = 1;
    summary.failed = 0;
    std::string json = AdminBackupDataCodec::GetInstance()->SerializeRestoreSummary(summary);
    ASSERT_FALSE(json.empty());
}

/**
 * @tc.name: SerializeRestoreSummary_Skipped_001
 * @tc.desc: Verify a skipped (non-blocking) restore item is counted in skippedCount, excluded
 *           from failedCount and the fail-details array, and does not turn the overall
 *           errorCode into BACKUP_PARTIAL_FAILED: overall errorCode stays "0" when nothing
 *           actually failed, while an extra SkippedInfo entry keeps 9200035 in the result
 *           for AP log traceability.
 * @tc.type: FUNC
 */
HWTEST_F(AdminBackupDataCodecTest, SerializeRestoreSummary_Skipped_001, TestSize.Level1)
{
    std::string json = AdminBackupDataCodec::GetInstance()->SerializeRestoreSummary(
        BuildSkippedRestoreSummary());
    ASSERT_FALSE(json.empty());
    ASSERT_NE(json.find("\"skippedCount\":1"), std::string::npos);
    ASSERT_NE(json.find("\"failedCount\":0"), std::string::npos);
    ASSERT_NE(json.find("\"errorCode\":\"0\""), std::string::npos);

    cJSON *root = cJSON_Parse(json.c_str());
    ASSERT_NE(root, nullptr);
    cJSON *resultInfo = cJSON_GetObjectItem(root, "resultInfo");
    ASSERT_TRUE(cJSON_IsArray(resultInfo));
    // 追加的 SkippedInfo 记录保留 9200035 供 AP 日志追溯，不改变整体成功语义
    AssertSkippedInfo(FindResultInfoByType(resultInfo, "SkippedInfo"));
    AssertCountInfo(FindResultInfoByType(resultInfo, "CountInfo"));
    AssertDetailInfo(FindResultInfoByType(resultInfo, "EdmRestoreDetail"));
    cJSON_Delete(root);
}

/**
 * @tc.name: Deserialize_001
 * @tc.desc: Deserialize empty bytes returns false.
 * @tc.type: FUNC
 */
HWTEST_F(AdminBackupDataCodecTest, Deserialize_001, TestSize.Level1)
{
    std::vector<uint8_t> empty;
    BackupPayload out;
    ASSERT_FALSE(AdminBackupDataCodec::GetInstance()->Deserialize(empty, out));
}

/**
 * @tc.name: Deserialize_002
 * @tc.desc: Deserialize accepts a payload with a newer numeric version (forward-compatible,
 *           fields are parsed under version gating) and keeps the version value.
 * @tc.type: FUNC
 */
HWTEST_F(AdminBackupDataCodecTest, Deserialize_002, TestSize.Level1)
{
    std::string json = R"({"version":3,"deviceId":"x","admins":[]})";
    std::vector<uint8_t> bytes(json.begin(), json.end());
    BackupPayload out;
    ASSERT_TRUE(AdminBackupDataCodec::GetInstance()->Deserialize(bytes, out));
    ASSERT_EQ(out.version, 3);
    ASSERT_TRUE(out.admins.empty());
}

/**
 * @tc.name: Deserialize_003
 * @tc.desc: Deserialize rejects a payload missing the admins array.
 * @tc.type: FUNC
 */
HWTEST_F(AdminBackupDataCodecTest, Deserialize_003, TestSize.Level1)
{
    std::string json = R"({"version":1,"deviceId":"x"})";
    std::vector<uint8_t> bytes(json.begin(), json.end());
    BackupPayload out;
    ASSERT_FALSE(AdminBackupDataCodec::GetInstance()->Deserialize(bytes, out));
}

} // namespace EDM
} // namespace OHOS
