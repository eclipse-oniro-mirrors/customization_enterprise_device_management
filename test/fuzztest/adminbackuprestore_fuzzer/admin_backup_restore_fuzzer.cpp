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

#include "admin_backup_restore_fuzzer.h"

#include <unistd.h>

#include <cstdlib>
#include <string>
#include <vector>

#include "common_fuzzer.h"
#include "element_name.h"
#include "message_parcel.h"
#include "utils.h"

#include "admin_backup_data_codec.h"
#include "admin_provisioning_proxy.h"
#include "backup_error_mapper.h"
#include "backup_extension_handler.h"
#include "restore_extension_handler.h"

namespace OHOS {
namespace EDM {
constexpr size_t STRING_COUNT = 10;
constexpr int32_t INT32_COUNT = 7;
constexpr size_t MIN_SIZE = sizeof(int32_t) * INT32_COUNT + STRING_COUNT;
constexpr uint32_t DEBUG_ADMIN_DIVISOR = 2;
constexpr int32_t INVALID_FD = -1;
constexpr int32_t BYTE_SIZE = 8;

// CommonFuzzer::GetU32Data(ptr, pos, size) always reads from ptr[0] and ignores the given pos, so
// every u32 field of the fuzz input would collapse to the same leading bytes. Reading the bytes at
// pos directly keeps the u32 fields independent from each other.
uint32_t GetFuzzU32(const uint8_t *data, int32_t &pos, size_t size)
{
    if (data == nullptr || pos < 0 || static_cast<size_t>(pos) >= size ||
        size - static_cast<size_t>(pos) < sizeof(uint32_t)) {
        return 0;
    }
    uint32_t value = 0;
    for (int32_t i = 0; i < static_cast<int32_t>(sizeof(uint32_t)); i++) {
        value |= static_cast<uint32_t>(data[pos + i]) << (BYTE_SIZE * i);
    }
    pos += static_cast<int32_t>(sizeof(uint32_t));
    return value;
}

// The fuzz derived values are grouped into one structure so that the helper functions keep within
// the five parameter limit.
struct FuzzInput {
    std::string deviceId;
    std::string errorInfo;
    std::string rawJson;
    uint32_t errorCode = 0;
};

void FuzzCodecIo(AdminBackupDataCodec *codec, const std::vector<uint8_t> &bytes);

AdminBackupItem BuildAdminItem(const uint8_t *data, int32_t &pos, int32_t stringSize, size_t size)
{
    AdminBackupItem item;
    item.bundleName = CommonFuzzer::GetString(data, pos, stringSize, size);
    item.abilityName = CommonFuzzer::GetString(data, pos, stringSize, size);
    item.userId = static_cast<int32_t>(GetFuzzU32(data, pos, size));
    item.adminType = static_cast<int32_t>(GetFuzzU32(data, pos, size));
    item.enableSource = static_cast<int32_t>(GetFuzzU32(data, pos, size));
    uint32_t debugFlag = GetFuzzU32(data, pos, size);
    item.isDebug = (debugFlag % DEBUG_ADMIN_DIVISOR) != 0;
    item.entName = CommonFuzzer::GetString(data, pos, stringSize, size);
    item.entDesc = CommonFuzzer::GetString(data, pos, stringSize, size);
    item.permissions.push_back(CommonFuzzer::GetString(data, pos, stringSize, size));
    item.managedEvents.push_back(static_cast<int32_t>(GetFuzzU32(data, pos, size)));
    item.parentAdminName = CommonFuzzer::GetString(data, pos, stringSize, size);
    item.accessiblePolicies.push_back(CommonFuzzer::GetString(data, pos, stringSize, size));
    item.runningMode = static_cast<int32_t>(GetFuzzU32(data, pos, size));
    return item;
}

void FillPayload(BackupPayload &payload, RestoreSummary &summary, const AdminBackupItem &item,
    const FuzzInput &input)
{
    payload.version = item.runningMode == 0 ? CURRENT_BACKUP_PAYLOAD_VERSION : item.runningMode;
    payload.deviceId = input.deviceId;
    payload.admins.push_back(item);

    RestoreItem restoreItem;
    restoreItem.bundleName = item.bundleName;
    restoreItem.expectType = AdminBackupDataCodec::AdminTypeToString(item.adminType);
    restoreItem.result = input.errorInfo;
    restoreItem.errorCode = static_cast<int32_t>(input.errorCode);
    restoreItem.errorInfo = input.errorInfo;
    restoreItem.idempotent = item.isDebug;
    restoreItem.skipped = !item.isDebug;

    summary.errorCode = static_cast<int32_t>(input.errorCode);
    summary.errorInfo = input.errorInfo;
    summary.succeeded = item.userId;
    summary.duplicateCount = item.adminType;
    summary.skipped = item.enableSource;
    summary.failed = item.runningMode;
    summary.details.push_back(restoreItem);
}

// Serialize and Deserialize drive the private json helpers of AdminBackupDataCodec, so the codec
// is fully covered without touching any non-public member.
void FuzzCodecRoundTrip(AdminBackupDataCodec *codec, const BackupPayload &payload,
    const RestoreSummary &summary, const FuzzInput &input)
{
    std::vector<uint8_t> bytes;
    (void)codec->Serialize(payload, bytes);
    BackupPayload parsedPayload;
    (void)codec->Deserialize(bytes, parsedPayload);
    std::vector<uint8_t> rawBytes(input.rawJson.begin(), input.rawJson.end());
    (void)codec->Deserialize(rawBytes, parsedPayload);

    BackupResult backupResult;
    backupResult.errorCode = static_cast<int32_t>(input.errorCode);
    backupResult.errorInfo = input.errorInfo;
    backupResult.adminCount = static_cast<int32_t>(payload.admins.size());
    (void)codec->SerializeBackupResult(backupResult);
    (void)codec->SerializeRestoreSummary(summary);
    (void)codec->SerializeErrorResult(input.errorCode, input.errorInfo);
    int32_t adminType = payload.admins.empty() ? 0 : payload.admins[0].adminType;
    (void)AdminBackupDataCodec::AdminTypeToString(adminType);
    FuzzCodecIo(codec, bytes);
}

void FuzzCodecIo(AdminBackupDataCodec *codec, const std::vector<uint8_t> &bytes)
{
    int32_t fds[DEBUG_ADMIN_DIVISOR] = { INVALID_FD, INVALID_FD };
    if (pipe(fds) == 0) {
        (void)codec->WriteAll(fds[1], bytes);
        close(fds[1]);
        fds[1] = INVALID_FD;
        std::vector<uint8_t> readBack;
        (void)codec->ReadAll(fds[0], readBack, bytes.size() + 1);
        close(fds[0]);
    }
    std::vector<uint8_t> invalidRead;
    (void)codec->ReadAll(INVALID_FD, invalidRead, 0);
    (void)codec->WriteAll(INVALID_FD, bytes);
}

// OnBackup is the public entry of BackupExtensionHandler, it collects the admins, prepares the
// backup data and writes the backup result internally.
void FuzzBackupHandler(BackupExtensionHandler *handler, const std::string &backupInfo)
{
    MessageParcel data;
    MessageParcel reply;
    data.WriteString(backupInfo);
    (void)handler->OnBackup(data, reply);
}

// OnRestore is the public entry of RestoreExtensionHandler, it verifies the input descriptor,
// reads and verifies the admins and finally writes the restore result internally.
void FuzzRestoreHandler(RestoreExtensionHandler *handler, const std::string &restoreInfo)
{
    int32_t pipeFds[DEBUG_ADMIN_DIVISOR] = { INVALID_FD, INVALID_FD };
    if (pipe(pipeFds) == 0) {
        if (!restoreInfo.empty()) {
            (void)write(pipeFds[1], restoreInfo.data(), restoreInfo.size());
        }
        close(pipeFds[1]);
        pipeFds[1] = INVALID_FD;
        MessageParcel pipeData;
        MessageParcel pipeReply;
        pipeData.WriteFileDescriptor(pipeFds[0]);
        pipeData.WriteString(restoreInfo);
        (void)handler->OnRestore(pipeData, pipeReply);
        if (pipeFds[0] >= 0) {
            close(pipeFds[0]);
        }
    } else {
        MessageParcel pipeData;
        MessageParcel pipeReply;
        pipeData.WriteInt32(INVALID_FD);
        pipeData.WriteString(restoreInfo);
        (void)handler->OnRestore(pipeData, pipeReply);
    }

    char path[] = "/tmp/edm_backup_fuzz_XXXXXX";
    int32_t fileFd = mkstemp(path);
    if (fileFd < 0) {
        return;
    }
    if (!restoreInfo.empty()) {
        (void)write(fileFd, restoreInfo.data(), restoreInfo.size());
    }
    (void)lseek(fileFd, 0, SEEK_SET);
    MessageParcel fileData;
    MessageParcel fileReply;
    fileData.WriteFileDescriptor(fileFd);
    fileData.WriteString(restoreInfo);
    (void)handler->OnRestore(fileData, fileReply);
    close(fileFd);
    unlink(path);
}

void FuzzProvisioningProxy(AdminProvisioningProxy *proxy, const std::vector<uint8_t> &bytes,
    const AdminBackupItem &item, const FuzzInput &input)
{
    int32_t resultCode = static_cast<int32_t>(input.errorCode);
    sptr<ApConnectionCallback> callback = new (std::nothrow) ApConnectionCallback();
    if (callback != nullptr) {
        AppExecFwk::ElementName element;
        element.SetBundleName(item.bundleName);
        element.SetAbilityName(item.abilityName);
        callback->OnAbilityConnectDone(element, nullptr, resultCode);
        callback->OnAbilityDisconnectDone(element, resultCode);
        callback->SetResultCode(resultCode);
        (void)callback->GetResultCode();
        (void)callback->WaitForRemote(0);
    }

    std::vector<uint8_t> packed;
    (void)proxy->BackupSign(bytes, packed);
    std::vector<AdminBackupItem> admins;
    (void)proxy->RestoreVerify(bytes, admins);
    (void)proxy->VerifyApIdentity();
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    TEST::Utils::SetEdmPermissions();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    AdminBackupItem item = BuildAdminItem(data, pos, stringSize, size);
    FuzzInput input;
    input.deviceId = CommonFuzzer::GetString(data, pos, stringSize, size);
    input.errorInfo = CommonFuzzer::GetString(data, pos, stringSize, size);
    input.rawJson = CommonFuzzer::GetString(data, pos, stringSize, size);
    input.errorCode = GetFuzzU32(data, pos, size);

    BackupPayload payload;
    RestoreSummary summary;
    FillPayload(payload, summary, item, input);

    FuzzCodecRoundTrip(AdminBackupDataCodec::GetInstance(), payload, summary, input);
    (void)BackupErrorMapper::ToBackupResultCode(static_cast<ErrCode>(input.errorCode));
    (void)BackupErrorMapper::PassThroughApCode(static_cast<int32_t>(input.errorCode));
    (void)BackupErrorMapper::GetErrorMessage(input.errorCode);
    (void)BackupErrorMapper::IsCalledByBackupRestoreFramework();
    FuzzBackupHandler(BackupExtensionHandler::GetInstance(), input.rawJson);
    FuzzRestoreHandler(RestoreExtensionHandler::GetInstance(), input.rawJson);
    std::vector<uint8_t> packedBytes = input.rawJson.empty() ? std::vector<uint8_t>() :
        std::vector<uint8_t>(input.rawJson.begin(), input.rawJson.end());
    FuzzProvisioningProxy(AdminProvisioningProxy::GetInstance(), packedBytes, item, input);
    return 0;
}
} // namespace EDM
} // namespace OHOS
