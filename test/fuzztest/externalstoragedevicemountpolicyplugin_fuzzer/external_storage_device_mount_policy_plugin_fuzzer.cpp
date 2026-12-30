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

#include "external_storage_device_mount_policy_plugin_fuzzer.h"

#include <string>

#include <system_ability_definition.h>

#define private public
#define protected public
#include "external_storage_device_mount_policy_plugin.h"
#undef private
#undef protected
#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "handle_policy_data.h"
#include "ienterprise_device_mgr.h"
#include "message_parcel.h"
#include "mount_policy.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 28;
constexpr size_t STRING_COUNT = 1;
constexpr size_t INT32_COUNT = 4;
constexpr int32_t MOUNT_POLICY_COUNT = 5;
constexpr int32_t MAX_MOUNT_POLICY = static_cast<int32_t>(MountPolicy::UNMOUNT);
const char* const FUZZ_VOLUME_ID = "vol-160-1";

class ExternalStorageDeviceMountPolicyFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void FuzzIpcPhase();
    void FuzzDirectPhase();
    void FuzzExecuteMountPolicyPhase();
    void FuzzHandlePolicyByIpc(int32_t policy, const std::string &volumeId);
    void FuzzGetPolicyByIpc();
    void FuzzHandlePolicyDirect(int32_t policy, const std::string &volumeId, int32_t userId);

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t pos_ = 0;
    int32_t stringSize_ = 0;
    int32_t userId_ = 0;
    int32_t queryPolicy_ = 0;
    int32_t rawPolicy_ = 0;
    int32_t fuzzPolicy_ = 0;
    std::string volumeId_;
    ExternalStorageDeviceMountPolicyPlugin plugin_;
};

void ExternalStorageDeviceMountPolicyFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    FuzzIpcPhase();
    FuzzDirectPhase();
    FuzzExecuteMountPolicyPhase();
}

void ExternalStorageDeviceMountPolicyFuzzer::ParseInput()
{
    pos_ = 0;
    stringSize_ = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    fuzzPolicy_ = static_cast<int32_t>(CommonFuzzer::GetU32Data(data_, pos_, size_)) % MOUNT_POLICY_COUNT;
    userId_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    queryPolicy_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    rawPolicy_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    volumeId_ = CommonFuzzer::GetString(data_, pos_, stringSize_, size_);
}

void ExternalStorageDeviceMountPolicyFuzzer::FuzzHandlePolicyByIpc(int32_t policy, const std::string &volumeId)
{
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::EXTERNAL_STORAGE_DEVICE_MOUNT_POLICY);
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    parcel.WriteInt32(userId_);
    parcel.WriteString(volumeId);
    parcel.WriteInt32(policy);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void ExternalStorageDeviceMountPolicyFuzzer::FuzzGetPolicyByIpc()
{
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::EXTERNAL_STORAGE_DEVICE_MOUNT_POLICY);
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    parcel.WriteInt32(userId_);
    parcel.WriteInt32(queryPolicy_);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void ExternalStorageDeviceMountPolicyFuzzer::FuzzIpcPhase()
{
    // Cover MOUNT_READ_WRITE / MOUNT_READ_ONLY / UNMOUNT and invalid policies through the IPC entry.
    for (int32_t policy = 0; policy < MOUNT_POLICY_COUNT; policy++) {
        FuzzHandlePolicyByIpc(policy, volumeId_);
        FuzzHandlePolicyByIpc(policy, FUZZ_VOLUME_ID);
    }
    FuzzGetPolicyByIpc();
}

void ExternalStorageDeviceMountPolicyFuzzer::FuzzHandlePolicyDirect(int32_t policy, const std::string &volumeId,
    int32_t userId)
{
    uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::EXTERNAL_STORAGE_DEVICE_MOUNT_POLICY);
    MessageParcel data;
    data.WriteString(volumeId);
    data.WriteInt32(policy);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    plugin_.OnHandlePolicy(funcCode, data, reply, handlePolicyData, userId);
}

void ExternalStorageDeviceMountPolicyFuzzer::FuzzDirectPhase()
{
    for (int32_t policy = 0; policy < MOUNT_POLICY_COUNT; policy++) {
        FuzzHandlePolicyDirect(policy, volumeId_, userId_);
        FuzzHandlePolicyDirect(policy, FUZZ_VOLUME_ID, EdmConstants::DEFAULT_USER_ID);
    }
    FuzzHandlePolicyDirect(rawPolicy_, volumeId_, userId_);
    FuzzHandlePolicyDirect(fuzzPolicy_, FUZZ_VOLUME_ID, userId_);
    // Cover the branch where reading volumeId/policy from an empty parcel fails.
    uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::EXTERNAL_STORAGE_DEVICE_MOUNT_POLICY);
    MessageParcel emptyData;
    MessageParcel emptyReply;
    HandlePolicyData emptyHandlePolicyData;
    plugin_.OnHandlePolicy(funcCode, emptyData, emptyReply, emptyHandlePolicyData, userId_);
    std::string policyData;
    plugin_.OnGetPolicy(policyData, emptyData, emptyReply, userId_);
}

void ExternalStorageDeviceMountPolicyFuzzer::FuzzExecuteMountPolicyPhase()
{
    // Cover all ExecuteMountPolicy branches directly: MOUNT_READ_WRITE / MOUNT_READ_ONLY / UNMOUNT / invalid.
    for (int32_t policy = 0; policy <= MAX_MOUNT_POLICY + 1; policy++) {
        plugin_.ExecuteMountPolicy(volumeId_, policy);
        plugin_.ExecuteMountPolicy(FUZZ_VOLUME_ID, policy);
    }
    plugin_.ExecuteMountPolicy(volumeId_, rawPolicy_);
    plugin_.ExecuteMountPolicy(FUZZ_VOLUME_ID, fuzzPolicy_);
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ExternalStorageDeviceMountPolicyFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
