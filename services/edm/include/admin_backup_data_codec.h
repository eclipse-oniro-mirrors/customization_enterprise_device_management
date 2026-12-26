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

#ifndef SERVICES_EDM_INCLUDE_ADMIN_BACKUP_DATA_CODEC_H
#define SERVICES_EDM_INCLUDE_ADMIN_BACKUP_DATA_CODEC_H

#include <cstdint>
#include <string>
#include <vector>

#include "cJSON.h"
#include "edm_errors.h"

namespace OHOS {
namespace EDM {

constexpr int32_t CURRENT_BACKUP_PAYLOAD_VERSION = 1;

struct AdminBackupItem {
    std::string bundleName;
    std::string abilityName;
    int32_t userId = 0;
    int32_t adminType = 0;
    int32_t enableSource = 0;
    bool isDebug = false;
    std::string entName;
    std::string entDesc;
    std::vector<std::string> permissions;
    std::vector<int32_t> managedEvents;
    std::string parentAdminName;
    std::vector<std::string> accessiblePolicies;
    int32_t runningMode = 0;
};

struct BackupPayload {
    int32_t version = CURRENT_BACKUP_PAYLOAD_VERSION;
    std::string deviceId;
    std::vector<AdminBackupItem> admins;
};

struct RestoreItem {
    std::string bundleName;
    std::string expectType;
    std::string result;
    int32_t errorCode = 0;
    std::string errorInfo;
    bool idempotent = false; // 幂等命中（已激活且与备份一致），计入 CountInfo.duplicateCount
    bool skipped = false;
};

struct RestoreSummary {
    int32_t errorCode = 0;
    std::string errorInfo;
    int32_t succeeded = 0;
    int32_t duplicateCount = 0; // 幂等命中数
    int32_t skipped = 0;
    int32_t failed = 0;
    std::vector<RestoreItem> details;
};

struct BackupResult {
    int32_t errorCode = 0;
    std::string errorInfo;
    int32_t adminCount = 0;
};

class AdminBackupDataCodec {
public:
    static AdminBackupDataCodec* GetInstance();

    bool Serialize(const BackupPayload &payload, std::vector<uint8_t> &outBytes);
    bool Deserialize(const std::vector<uint8_t> &bytes, BackupPayload &outPayload);
    ErrCode ReadAll(int32_t fd, std::vector<uint8_t> &outData, size_t maxSize);
    ErrCode WriteAll(int32_t fd, const std::vector<uint8_t> &data);
    std::string SerializeBackupResult(const BackupResult &result);
    std::string SerializeRestoreSummary(const RestoreSummary &summary);
    std::string SerializeErrorResult(uint32_t errorCode, const std::string &errorInfo);
    static std::string AdminTypeToString(int32_t adminType);

private:
    AdminBackupDataCodec() = default;
    ~AdminBackupDataCodec() = default;
    static cJSON *CreateAdminJson(const AdminBackupItem &item);
    static void AddStringArrayToObject(cJSON *obj, const char *key, const std::vector<std::string> &values);
    static void ParseAdminItem(cJSON *item, AdminBackupItem &admin, int32_t version);
    static void ParseBaseFields(cJSON *item, AdminBackupItem &admin);
    static void ParseExtendedFields(cJSON *item, AdminBackupItem &admin);
    static void ParseStringArray(cJSON *item, const char *key, std::vector<std::string> &out);
    static void WriteErrorInfo(cJSON *resultInfo, uint32_t errorCode, const std::string &errorInfo);
    static void WriteSkippedInfo(cJSON *resultInfo, int32_t skippedCount);
    static void WriteDetailArray(cJSON *info, const std::vector<std::string> &details);
    static void WriteCountInfo(cJSON *resultInfo, int32_t successCount, int32_t duplicateCount,
        int32_t skippedCount, int32_t failedCount, const std::vector<std::string> &details);
    static std::string PrintResultInfo(cJSON *root);
    static cJSON *CreateResultInfoRoot(cJSON **outResultInfo);
    static std::vector<std::string> CollectFailDetails(const RestoreSummary &summary);
    static cJSON *CreateRestoreDetailItem(const RestoreItem &item);
    static void WriteRestoreDetail(cJSON *resultInfo, const std::vector<RestoreItem> &details);
};

} // namespace EDM
} // namespace OHOS

#endif // SERVICES_EDM_INCLUDE_ADMIN_BACKUP_DATA_CODEC_H
