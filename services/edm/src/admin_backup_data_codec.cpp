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

#include "admin_backup_data_codec.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <memory>

#include "admin_type.h"
#include "backup_error_mapper.h"
#include "cJSON.h"
#include "edm_log.h"

namespace OHOS {
namespace EDM {

namespace {
constexpr int32_t READ_BUFFER_SIZE = 64 * 1024; // 64 KiB
constexpr int32_t MAX_DETAIL_COUNT = 50;
constexpr const char* KEY_VERSION = "version";
constexpr const char* KEY_DEVICE_ID = "deviceId";
constexpr const char* KEY_ADMINS = "admins";
constexpr const char* KEY_BUNDLE_NAME = "bundleName";
constexpr const char* KEY_ABILITY_NAME = "abilityName";
constexpr const char* KEY_USER_ID = "userId";
constexpr const char* KEY_ADMIN_TYPE = "adminType";
constexpr const char* KEY_ENABLE_SOURCE = "enableSource";
constexpr const char* KEY_IS_DEBUG = "isDebug";
constexpr const char* KEY_ENT_NAME = "entName";
constexpr const char* KEY_ENT_DESC = "entDesc";
constexpr const char* KEY_PERMISSIONS = "permissions";
constexpr const char* KEY_MANAGED_EVENTS = "managedEvents";
constexpr const char* KEY_PARENT_ADMIN = "parentAdminName";
constexpr const char* KEY_ACCESSIBLE_POLICIES = "accessiblePolicies";
constexpr const char* KEY_RUNNING_MODE = "runningMode";
} // namespace

AdminBackupDataCodec* AdminBackupDataCodec::GetInstance()
{
    static AdminBackupDataCodec instance;
    return &instance;
}

bool AdminBackupDataCodec::Serialize(const BackupPayload &payload, std::vector<uint8_t> &outBytes)
{
    cJSON *root = cJSON_CreateObject();
    if (root == nullptr) {
        EDMLOGE("Serialize: create root failed");
        return false;
    }
    cJSON_AddNumberToObject(root, KEY_VERSION, payload.version);
    if (!payload.deviceId.empty()) {
        cJSON_AddStringToObject(root, KEY_DEVICE_ID, payload.deviceId.c_str());
    }
    cJSON *admins = cJSON_CreateArray();
    if (admins == nullptr) {
        cJSON_Delete(root);
        EDMLOGE("Serialize: create admins array failed");
        return false;
    }
    if (!cJSON_AddItemToObject(root, KEY_ADMINS, admins)) {
        cJSON_Delete(admins);
        cJSON_Delete(root);
        EDMLOGE("Serialize: add admins array failed");
        return false;
    }
    for (const auto &item : payload.admins) {
        cJSON *obj = CreateAdminJson(item);
        if (obj == nullptr) {
            cJSON_Delete(root);
            EDMLOGE("Serialize: create admin obj failed");
            return false;
        }
        if (!cJSON_AddItemToArray(admins, obj)) {
            cJSON_Delete(obj);
            cJSON_Delete(root);
            EDMLOGE("Serialize: add admin obj failed");
            return false;
        }
    }
    char *jsonStr = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (jsonStr == nullptr) {
        EDMLOGE("Serialize: print json failed");
        return false;
    }
    size_t len = std::strlen(jsonStr);
    outBytes.assign(reinterpret_cast<uint8_t *>(jsonStr), reinterpret_cast<uint8_t *>(jsonStr) + len);
    cJSON_free(jsonStr);
    return true;
}

void AdminBackupDataCodec::AddStringArrayToObject(cJSON *obj, const char *key,
    const std::vector<std::string> &values)
{
    cJSON *arr = cJSON_CreateArray();
    if (arr == nullptr) {
        EDMLOGE("AddStringArrayToObject: create array failed, key=%{public}s", key);
        return;
    }
    for (const auto &value : values) {
        cJSON *node = cJSON_CreateString(value.c_str());
        if (node == nullptr) {
            continue;
        }
        if (!cJSON_AddItemToArray(arr, node)) {
            cJSON_Delete(node);
        }
    }
    if (!cJSON_AddItemToObject(obj, key, arr)) {
        EDMLOGE("AddStringArrayToObject: add array to object failed, key=%{public}s", key);
        cJSON_Delete(arr);
    }
}

cJSON *AdminBackupDataCodec::CreateAdminJson(const AdminBackupItem &item)
{
    cJSON *obj = cJSON_CreateObject();
    if (obj == nullptr) {
        return nullptr;
    }
    cJSON_AddStringToObject(obj, KEY_BUNDLE_NAME, item.bundleName.c_str());
    cJSON_AddStringToObject(obj, KEY_ABILITY_NAME, item.abilityName.c_str());
    cJSON_AddNumberToObject(obj, KEY_USER_ID, item.userId);
    cJSON_AddNumberToObject(obj, KEY_ADMIN_TYPE, item.adminType);
    cJSON_AddNumberToObject(obj, KEY_ENABLE_SOURCE, item.enableSource);
    cJSON_AddBoolToObject(obj, KEY_IS_DEBUG, static_cast<cJSON_bool>(item.isDebug));
    cJSON_AddStringToObject(obj, KEY_ENT_NAME, item.entName.c_str());
    cJSON_AddStringToObject(obj, KEY_ENT_DESC, item.entDesc.c_str());
    AddStringArrayToObject(obj, KEY_PERMISSIONS, item.permissions);
    cJSON *events = cJSON_CreateArray();
    if (events != nullptr) {
        for (int32_t event : item.managedEvents) {
            cJSON *node = cJSON_CreateNumber(event);
            if (node == nullptr) {
                continue;
            }
            if (!cJSON_AddItemToArray(events, node)) {
                cJSON_Delete(node);
            }
        }
        if (!cJSON_AddItemToObject(obj, KEY_MANAGED_EVENTS, events)) {
            EDMLOGE("CreateAdminJson: add managed events failed, %{public}s", item.bundleName.c_str());
            cJSON_Delete(events);
        }
    }
    cJSON_AddStringToObject(obj, KEY_PARENT_ADMIN, item.parentAdminName.c_str());
    AddStringArrayToObject(obj, KEY_ACCESSIBLE_POLICIES, item.accessiblePolicies);
    cJSON_AddNumberToObject(obj, KEY_RUNNING_MODE, item.runningMode);
    return obj;
}

void AdminBackupDataCodec::ParseStringArray(cJSON *item, const char *key, std::vector<std::string> &out)
{
    cJSON *arr = cJSON_GetObjectItem(item, key);
    if (arr == nullptr || !cJSON_IsArray(arr)) {
        return;
    }
    cJSON *node = nullptr;
    cJSON_ArrayForEach(node, arr)
    {
        if (cJSON_IsString(node)) {
            out.push_back(node->valuestring);
        }
    }
}

void AdminBackupDataCodec::ParseBaseFields(cJSON *item, AdminBackupItem &admin)
{
    cJSON *bn = cJSON_GetObjectItem(item, KEY_BUNDLE_NAME);
    if (bn != nullptr && cJSON_IsString(bn)) {
        admin.bundleName = bn->valuestring;
    }
    cJSON *ab = cJSON_GetObjectItem(item, KEY_ABILITY_NAME);
    if (ab != nullptr && cJSON_IsString(ab)) {
        admin.abilityName = ab->valuestring;
    }
    cJSON *uid = cJSON_GetObjectItem(item, KEY_USER_ID);
    if (uid != nullptr && cJSON_IsNumber(uid)) {
        admin.userId = uid->valueint;
    }
    cJSON *at = cJSON_GetObjectItem(item, KEY_ADMIN_TYPE);
    if (at != nullptr && cJSON_IsNumber(at)) {
        admin.adminType = at->valueint;
    }
    cJSON *es = cJSON_GetObjectItem(item, KEY_ENABLE_SOURCE);
    if (es != nullptr && cJSON_IsNumber(es)) {
        admin.enableSource = es->valueint;
    }
    cJSON *dbg = cJSON_GetObjectItem(item, KEY_IS_DEBUG);
    if (dbg != nullptr) {
        admin.isDebug = cJSON_IsTrue(dbg);
    }
}

void AdminBackupDataCodec::ParseExtendedFields(cJSON *item, AdminBackupItem &admin)
{
    cJSON *entName = cJSON_GetObjectItem(item, KEY_ENT_NAME);
    if (entName != nullptr && cJSON_IsString(entName)) {
        admin.entName = entName->valuestring;
    }
    cJSON *entDesc = cJSON_GetObjectItem(item, KEY_ENT_DESC);
    if (entDesc != nullptr && cJSON_IsString(entDesc)) {
        admin.entDesc = entDesc->valuestring;
    }
    ParseStringArray(item, KEY_PERMISSIONS, admin.permissions);
    cJSON *events = cJSON_GetObjectItem(item, KEY_MANAGED_EVENTS);
    if (events != nullptr && cJSON_IsArray(events)) {
        cJSON *node = nullptr;
        cJSON_ArrayForEach(node, events)
        {
            if (cJSON_IsNumber(node)) {
                admin.managedEvents.push_back(node->valueint);
            }
        }
    }
    cJSON *parent = cJSON_GetObjectItem(item, KEY_PARENT_ADMIN);
    if (parent != nullptr && cJSON_IsString(parent)) {
        admin.parentAdminName = parent->valuestring;
    }
    ParseStringArray(item, KEY_ACCESSIBLE_POLICIES, admin.accessiblePolicies);
    cJSON *runningMode = cJSON_GetObjectItem(item, KEY_RUNNING_MODE);
    if (runningMode != nullptr && cJSON_IsNumber(runningMode)) {
        admin.runningMode = runningMode->valueint;
    }
}

void AdminBackupDataCodec::ParseAdminItem(cJSON *item, AdminBackupItem &admin, int32_t version)
{
    // 字段按备份 payload 版本递增解析，后续版本新增字段时追加 version >= N 的分支
    if (version >= 1) {
        ParseBaseFields(item, admin);
        ParseExtendedFields(item, admin);
    }
}

bool AdminBackupDataCodec::Deserialize(const std::vector<uint8_t> &bytes, BackupPayload &outPayload)
{
    if (bytes.empty()) {
        EDMLOGE("Deserialize: empty bytes");
        return false;
    }
    std::string jsonStr(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    cJSON *root = cJSON_ParseWithLength(jsonStr.c_str(), jsonStr.size());
    if (root == nullptr) {
        EDMLOGE("Deserialize: parse json failed");
        return false;
    }
    cJSON *version = cJSON_GetObjectItem(root, KEY_VERSION);
    if (version == nullptr || !cJSON_IsNumber(version)) {
        cJSON_Delete(root);
        EDMLOGE("Deserialize: unsupported payload version");
        return false;
    }
    outPayload.version = version->valueint;
    cJSON *deviceId = cJSON_GetObjectItem(root, KEY_DEVICE_ID);
    if (deviceId != nullptr && cJSON_IsString(deviceId)) {
        outPayload.deviceId = deviceId->valuestring;
    }
    cJSON *admins = cJSON_GetObjectItem(root, KEY_ADMINS);
    if (admins == nullptr || !cJSON_IsArray(admins)) {
        cJSON_Delete(root);
        EDMLOGE("Deserialize: admins missing or not an array");
        return false;
    }
    cJSON *item = nullptr;
    cJSON_ArrayForEach(item, admins)
    {
        if (!cJSON_IsObject(item)) {
            continue;
        }
        AdminBackupItem admin;
        ParseAdminItem(item, admin, outPayload.version);
        outPayload.admins.push_back(std::move(admin));
    }
    cJSON_Delete(root);
    return true;
}

ErrCode AdminBackupDataCodec::ReadAll(int32_t fd, std::vector<uint8_t> &outData, size_t maxSize)
{
    if (fd < 0) {
        EDMLOGE("ReadAll: invalid fd %{public}d", fd);
        return EdmReturnErrCode::PARAM_ERROR;
    }
    if (maxSize == 0) {
        EDMLOGE("ReadAll: invalid maxSize 0");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    outData.clear();
    std::vector<uint8_t> buffer(READ_BUFFER_SIZE);
    ssize_t n = 0;
    while ((n = read(fd, buffer.data(), buffer.size())) != 0) {
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            EDMLOGE("ReadAll: read failed, errno=%{public}d", errno);
            return EdmReturnErrCode::EXECUTE_TIME_OUT;
        }
        if (outData.size() + static_cast<size_t>(n) > maxSize) {
            EDMLOGE("ReadAll: data size exceeds limit, size=%{public}zu, maxSize=%{public}zu",
                outData.size() + static_cast<size_t>(n), maxSize);
            return EdmReturnErrCode::PARAM_ERROR;
        }
        outData.insert(outData.end(), buffer.data(), buffer.data() + n);
    }
    return ERR_OK;
}

ErrCode AdminBackupDataCodec::WriteAll(int32_t fd, const std::vector<uint8_t> &data)
{
    if (fd < 0) {
        EDMLOGE("WriteAll: invalid fd %{public}d", fd);
        return EdmReturnErrCode::PARAM_ERROR;
    }
    size_t total = data.size();
    size_t written = 0;
    while (written < total) {
        ssize_t n = write(fd, data.data() + written, total - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            EDMLOGE("WriteAll: write failed, errno=%{public}d", errno);
            return EdmReturnErrCode::EXECUTE_TIME_OUT;
        }
        if (n == 0) {
            EDMLOGE("WriteAll: write returned 0, written=%{public}zu", written);
            return EdmReturnErrCode::EXECUTE_TIME_OUT;
        }
        written += static_cast<size_t>(n);
    }
    return ERR_OK;
}

void AdminBackupDataCodec::WriteErrorInfo(cJSON *resultInfo, uint32_t errorCode, const std::string &errorInfo)
{
    cJSON *obj = cJSON_CreateObject();
    if (obj == nullptr) {
        return;
    }
    cJSON_AddStringToObject(obj, "type", "ErrorInfo");
    cJSON_AddStringToObject(obj, "errorCode", std::to_string(errorCode).c_str());
    std::string info = errorInfo.empty() ? BackupErrorMapper::GetErrorMessage(errorCode) : errorInfo;
    cJSON_AddStringToObject(obj, "errorInfo", info.c_str());
    if (!cJSON_AddItemToArray(resultInfo, obj)) {
        cJSON_Delete(obj);
    }
}

void AdminBackupDataCodec::WriteSkippedInfo(cJSON *resultInfo, int32_t skippedCount)
{
    cJSON *obj = cJSON_CreateObject();
    if (obj == nullptr) {
        return;
    }
    cJSON_AddStringToObject(obj, "type", "SkippedInfo");
    // Keep BACKUP_PARTIAL_FAILED(9200035) in the result for log traceability; the overall
    // result stays "0" because skipped items are non-blocking and not counted as failures.
    cJSON_AddStringToObject(obj, "errorCode",
        std::to_string(EdmReturnErrCode::BACKUP_PARTIAL_FAILED).c_str());
    cJSON_AddStringToObject(obj, "errorInfo",
        BackupErrorMapper::GetErrorMessage(EdmReturnErrCode::BACKUP_PARTIAL_FAILED).c_str());
    cJSON_AddNumberToObject(obj, "skippedCount", skippedCount);
    if (!cJSON_AddItemToArray(resultInfo, obj)) {
        cJSON_Delete(obj);
    }
}

void AdminBackupDataCodec::WriteDetailArray(cJSON *info, const std::vector<std::string> &details)
{
    cJSON *detailArr = cJSON_CreateArray();
    if (detailArr == nullptr) {
        return;
    }
    if (!cJSON_AddItemToObject(info, "details", detailArr)) {
        cJSON_Delete(detailArr);
        return;
    }
    int32_t count = 0;
    for (const auto &detail : details) {
        if (++count > MAX_DETAIL_COUNT) {
            break;
        }
        cJSON *detailNode = cJSON_CreateString(detail.c_str());
        if (detailNode == nullptr) {
            continue;
        }
        if (!cJSON_AddItemToArray(detailArr, detailNode)) {
            cJSON_Delete(detailNode);
        }
    }
}

void AdminBackupDataCodec::WriteCountInfo(cJSON *resultInfo, int32_t successCount, int32_t duplicateCount,
    int32_t skippedCount, int32_t failedCount, const std::vector<std::string> &details)
{
    cJSON *obj = cJSON_CreateObject();
    cJSON *infos = cJSON_CreateArray();
    cJSON *info = cJSON_CreateObject();
    if (obj == nullptr || infos == nullptr || info == nullptr) {
        cJSON_Delete(obj);
        cJSON_Delete(infos);
        cJSON_Delete(info);
        return;
    }
    cJSON_AddStringToObject(obj, "type", "CountInfo");
    cJSON_AddStringToObject(info, "backupInfo", "edmAdmin");
    cJSON_AddNumberToObject(info, "successCount", successCount);
    cJSON_AddNumberToObject(info, "duplicateCount", duplicateCount);
    cJSON_AddNumberToObject(info, "skippedCount", skippedCount);
    cJSON_AddNumberToObject(info, "failedCount", failedCount);
    WriteDetailArray(info, details);
    if (!cJSON_AddItemToArray(infos, info)) {
        cJSON_Delete(obj);
        cJSON_Delete(infos);
        cJSON_Delete(info);
        return;
    }
    if (!cJSON_AddItemToObject(obj, "infos", infos)) {
        cJSON_Delete(obj);
        cJSON_Delete(infos);
        return;
    }
    if (!cJSON_AddItemToArray(resultInfo, obj)) {
        cJSON_Delete(obj);
    }
}

std::string AdminBackupDataCodec::PrintResultInfo(cJSON *root)
{
    char *jsonStr = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (jsonStr == nullptr) {
        return "{}";
    }
    std::string ret(jsonStr);
    cJSON_free(jsonStr);
    return ret;
}

cJSON *AdminBackupDataCodec::CreateResultInfoRoot(cJSON **outResultInfo)
{
    cJSON *root = cJSON_CreateObject();
    if (root == nullptr) {
        return nullptr;
    }
    cJSON *resultInfo = cJSON_CreateArray();
    if (resultInfo == nullptr) {
        cJSON_Delete(root);
        return nullptr;
    }
    if (!cJSON_AddItemToObject(root, "resultInfo", resultInfo)) {
        cJSON_Delete(resultInfo);
        cJSON_Delete(root);
        return nullptr;
    }
    *outResultInfo = resultInfo;
    return root;
}

std::vector<std::string> AdminBackupDataCodec::CollectFailDetails(const RestoreSummary &summary)
{
    std::vector<std::string> failDetails;
    for (const auto &item : summary.details) {
        if (!item.skipped && item.errorCode != 0) {
            failDetails.push_back(item.bundleName + ": " + std::to_string(item.errorCode));
        }
    }
    return failDetails;
}

cJSON *AdminBackupDataCodec::CreateRestoreDetailItem(const RestoreItem &item)
{
    cJSON *obj = cJSON_CreateObject();
    if (obj == nullptr) {
        return nullptr;
    }
    cJSON_AddStringToObject(obj, "bundleName", item.bundleName.c_str());
    cJSON_AddStringToObject(obj, "expectType", item.expectType.c_str());
    cJSON_AddStringToObject(obj, "result", item.result.c_str());
    cJSON_AddNumberToObject(obj, "errorCode", item.errorCode);
    std::string info = item.errorInfo.empty()
        ? BackupErrorMapper::GetErrorMessage(static_cast<uint32_t>(item.errorCode))
        : item.errorInfo;
    cJSON_AddStringToObject(obj, "errorInfo", info.c_str());
    return obj;
}

void AdminBackupDataCodec::WriteRestoreDetail(cJSON *resultInfo, const std::vector<RestoreItem> &details)
{
    cJSON *detailObj = cJSON_CreateObject();
    cJSON *detailArr = cJSON_CreateArray();
    if (detailObj == nullptr || detailArr == nullptr) {
        cJSON_Delete(detailObj);
        cJSON_Delete(detailArr);
        return;
    }
    cJSON_AddStringToObject(detailObj, "type", "EdmRestoreDetail");
    if (!cJSON_AddItemToObject(detailObj, "details", detailArr)) {
        cJSON_Delete(detailObj);
        cJSON_Delete(detailArr);
        return;
    }
    for (const auto &item : details) {
        cJSON *obj = CreateRestoreDetailItem(item);
        if (obj == nullptr) {
            continue;
        }
        if (!cJSON_AddItemToArray(detailArr, obj)) {
            cJSON_Delete(obj);
        }
    }
    if (!cJSON_AddItemToArray(resultInfo, detailObj)) {
        cJSON_Delete(detailObj);
    }
}

std::string AdminBackupDataCodec::SerializeBackupResult(const BackupResult &result)
{
    cJSON *resultInfo = nullptr;
    cJSON *root = CreateResultInfoRoot(&resultInfo);
    if (root == nullptr) {
        return "{}";
    }
    // 备份为整体操作：任一步失败即整体失败，仅 ErrorInfo；成功时附 CountInfo
    WriteErrorInfo(resultInfo, static_cast<uint32_t>(result.errorCode), result.errorInfo);
    if (result.errorCode == 0) {
        WriteCountInfo(resultInfo, result.adminCount, 0, 0, 0, {});
    }
    return PrintResultInfo(root);
}

std::string AdminBackupDataCodec::SerializeRestoreSummary(const RestoreSummary &summary)
{
    cJSON *resultInfo = nullptr;
    cJSON *root = CreateResultInfoRoot(&resultInfo);
    if (root == nullptr) {
        return "{}";
    }
    bool partial = summary.failed > 0;
    uint32_t overall = partial ? EdmReturnErrCode::BACKUP_PARTIAL_FAILED : 0;
    WriteErrorInfo(resultInfo, overall, partial ? BackupErrorMapper::GetErrorMessage(overall) : summary.errorInfo);
    if (!partial && summary.skipped > 0) {
        WriteSkippedInfo(resultInfo, summary.skipped);
    }
    WriteCountInfo(resultInfo, summary.succeeded, summary.duplicateCount, summary.skipped, summary.failed,
        CollectFailDetails(summary));
    WriteRestoreDetail(resultInfo, summary.details);
    return PrintResultInfo(root);
}

std::string AdminBackupDataCodec::SerializeErrorResult(uint32_t errorCode, const std::string &errorInfo)
{
    cJSON *resultInfo = nullptr;
    cJSON *root = CreateResultInfoRoot(&resultInfo);
    if (root == nullptr) {
        return "{}";
    }
    WriteErrorInfo(resultInfo, errorCode, errorInfo);
    return PrintResultInfo(root);
}

std::string AdminBackupDataCodec::AdminTypeToString(int32_t adminType)
{
    switch (adminType) {
        case static_cast<int32_t>(AdminType::ENT):
            return "SDA";
        case static_cast<int32_t>(AdminType::NORMAL):
        case static_cast<int32_t>(AdminType::SUB_SUPER_ADMIN):
        case static_cast<int32_t>(AdminType::BYOD):
        default:
            return "DA";
    }
}

} // namespace EDM
} // namespace OHOS
