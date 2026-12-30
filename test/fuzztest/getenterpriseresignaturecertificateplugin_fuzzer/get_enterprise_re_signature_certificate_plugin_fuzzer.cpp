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

#include "get_enterprise_re_signature_certificate_plugin_fuzzer.h"

#include "bundle_mgr_proxy.h"
#include "common_fuzzer.h"
#define protected public
#define private public
#include "install_enterprise_re_signature_certificate_plugin.h"
#undef protected
#undef private
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "ienterprise_device_mgr.h"
#include "message_parcel.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 28;
constexpr size_t STRING_COUNT = 3;
constexpr int32_t CERT_INFO_COUNT = 11;
constexpr int32_t ALIAS_INTERVAL = 3;
constexpr int32_t ENTERPRISE_NAME_INTERVAL = 2;

class GetEnterpriseReSignatureCertificateFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void FuzzIpcQuery();
    void FuzzIpcQueryWithCode(uint32_t code);
    void FuzzPluginGetPolicy();
    void FuzzWriteCertInfos();
    void FuzzHandlePolicyFallback();

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t userId_ = 0;
    int32_t accountId_ = 0;
    int64_t notAfter_ = 0;
    std::string certificateAlias_;
    std::string enterpriseName_;
    std::string policyData_;
    InstallEnterpriseReSignatureCertificatePlugin plugin_;
};

void GetEnterpriseReSignatureCertificateFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    FuzzIpcQuery();
    FuzzPluginGetPolicy();
    FuzzWriteCertInfos();
    FuzzHandlePolicyFallback();
}

void GetEnterpriseReSignatureCertificateFuzzer::ParseInput()
{
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size_ - sizeof(int32_t) * 2 - sizeof(int64_t)) / STRING_COUNT);
    userId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    accountId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    notAfter_ = CommonFuzzer::GetLong(data_, pos, size_);
    certificateAlias_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    enterpriseName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    policyData_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
}

void GetEnterpriseReSignatureCertificateFuzzer::FuzzIpcQuery()
{
    uint32_t newCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::INSTALL_ENTERPRISE_RE_SIGNATURE_CERTIFICATE);
    FuzzIpcQueryWithCode(newCode);
    uint32_t oldCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::INSTALL_ENTERPRISE_RE_SIGNATURE_CERTIFICATE);
    FuzzIpcQueryWithCode(oldCode);
}

void GetEnterpriseReSignatureCertificateFuzzer::FuzzIpcQueryWithCode(uint32_t code)
{
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    parcel.WriteInt32(userId_);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void GetEnterpriseReSignatureCertificateFuzzer::FuzzPluginGetPolicy()
{
    std::string policyData = policyData_;
    MessageParcel data;
    data.WriteInt32(userId_);
    MessageParcel reply;
    plugin_.OnGetPolicy(policyData, data, reply, userId_);
    MessageParcel emptyData;
    MessageParcel emptyReply;
    plugin_.OnGetPolicy(policyData, emptyData, emptyReply, userId_);
    MessageParcel otherUserReply;
    plugin_.OnGetPolicy(policyData, data, otherUserReply, EdmConstants::DEFAULT_USER_ID);
}

void GetEnterpriseReSignatureCertificateFuzzer::FuzzWriteCertInfos()
{
    MessageParcel emptyReply;
    std::vector<AppExecFwk::EnterpriseCertInfo> emptyInfos;
    plugin_.WriteCertInfos(emptyInfos, emptyReply);
    std::vector<AppExecFwk::EnterpriseCertInfo> certInfos;
    for (int32_t i = 0; i < CERT_INFO_COUNT; ++i) {
        AppExecFwk::EnterpriseCertInfo certInfo;
        if (i % ALIAS_INTERVAL != 0) {
            certInfo.certAlias = certificateAlias_ + std::to_string(i);
        }
        if (i % ENTERPRISE_NAME_INTERVAL != 0) {
            certInfo.enterpriseName = enterpriseName_;
        }
        certInfo.notAfter = notAfter_ + static_cast<int64_t>(i);
        certInfos.emplace_back(certInfo);
    }
    MessageParcel reply;
    plugin_.WriteCertInfos(certInfos, reply);
}

void GetEnterpriseReSignatureCertificateFuzzer::FuzzHandlePolicyFallback()
{
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::INSTALL_ENTERPRISE_RE_SIGNATURE_CERTIFICATE);
    MessageParcel data;
    data.WriteInt32(accountId_);
    data.WriteString(certificateAlias_);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    plugin_.OnHandlePolicy(code, data, reply, handlePolicyData, userId_);
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    GetEnterpriseReSignatureCertificateFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
