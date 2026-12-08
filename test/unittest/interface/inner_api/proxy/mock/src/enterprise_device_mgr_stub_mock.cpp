/*
 * Copyright (c) 2022-2024 Huawei Device Co., Ltd.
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

#include "enterprise_device_mgr_stub_mock.h"

#include <fcntl.h>

#include <string>

#include "application_instance.h"
#include "ashmem.h"
#include "array_odd_burn_usb_device_serializer.h"
#include "bundle_storage_info.h"
#include "domain_filter_rule.h"
#include "edm_bundle_info.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "external_storage_device_info.h"
#include "firewall_rule.h"
#include "patch_info.h"
#include "http_proxy.h"
#include "iptables_utils.h"
#include "net_stats_utils.h"
#include "odd_burn_usb_device.h"
#include "os_account_info.h"
#include "shared_path_info.h"
#include "sms_message_info.h"
#include "update_policy_utils.h"
#include "usb_device_id.h"
#include "usb_interface_type.h"
#include "wifi_id.h"
#include "window_state_info.h"
#include "main_window_states.h"

namespace OHOS {
namespace EDM {
const uint32_t APPID_MAX_SIZE = 200;
const int32_t BASE_CLASS = 3;
const int32_t SUB_CLASS = 1;
const int32_t PROTOCOL = 2;
const int32_t TEST_BUNDLE_SIZE = 3;
const int32_t TEST_APP_SIZE = 1024;
const int32_t TEST_DATA_SIZE = 2048;
const int64_t TEST_PATCH_INSTALL_TIME = 1710000000000;
const int64_t TEST_TIMER = 1722470500;
const std::string TEST_TARGET_PATH = "/data/service/el1/public/edm/test.txt";
const int32_t ODD_BURN_NO_MATCH_VENDOR_ID = 2;
const int32_t ODD_BURN_NO_MATCH_PRODUCT_ID = 8;

int EnterpriseDeviceMgrStubMock::InvokeGetEnterpriseManagedTips(std::string &result)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeGetEnterpriseInfo";
    result = "mock-lockinfo";
    return ERR_OK;
}

int EnterpriseDeviceMgrStubMock::InvokeGetEnterpriseInfo(const AppExecFwk::ElementName &admin, EntInfo &entInfo)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeGetEnterpriseInfo";
    entInfo.enterpriseName = "test";
    entInfo.description = "this is test";
    return ERR_OK;
}

int EnterpriseDeviceMgrStubMock::InvokeGetEnterpriseInfoFail(const AppExecFwk::ElementName &admin, EntInfo &entInfo)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeGetEnterpriseInfoFail";
    entInfo.enterpriseName = "";
    entInfo.description = "";
    return ERR_OK;
}

int EnterpriseDeviceMgrStubMock::InvokeIsAdminEnabledFail(
    const AppExecFwk::ElementName &admin, int32_t userId, bool &isEnabled)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeIsAdminEnabled";
    isEnabled = false;
    return ERR_OK;
}

int EnterpriseDeviceMgrStubMock::InvokeIsSuperAdminFail(const std::string &bundleName, bool &isSuper)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeIsSuperAdminFail";
    isSuper = false;
    return ERR_OK;
}

int EnterpriseDeviceMgrStubMock::InvokeIsByodAdminFail(const AppExecFwk::ElementName &admin, bool &isByod)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeIsByodAdminFail";
    isByod = false;
    return ERR_OK;
}

int EnterpriseDeviceMgrStubMock::InvokeGetSuperAdmin(std::string &bundleName, std::string &abilityName)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeGetSuperAdmin";
    bundleName = RETURN_STRING;
    abilityName = RETURN_STRING;
    return ERR_OK;
}

int EnterpriseDeviceMgrStubMock::InvokeGetAdmins(std::vector<std::shared_ptr<AAFwk::Want>> &wants)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeGetAdmins";
    std::shared_ptr<AAFwk::Want> want = std::make_shared<AAFwk::Want>();
    std::string bundleName = "com.edm.test.demo";
    std::string abilityName = "test.ability";
    want->SetParam("bundleName", bundleName);
    want->SetParam("abilityName", abilityName);
    want->SetParam("adminType", static_cast<int32_t>(AdminType::BYOD));
    want->SetParam("enableSource", static_cast<int32_t>(EnableSource::DEPLOY));
    wants.push_back(want);
    return ERR_OK;
}

int EnterpriseDeviceMgrStubMock::InvokeGetAdminInfos(std::vector<std::shared_ptr<AAFwk::Want>> &wants)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeGetAdminInfos";
    std::shared_ptr<AAFwk::Want> want = std::make_shared<AAFwk::Want>();
    std::string bundleName = "com.edm.test.demo";
    std::string abilityName = "test.ability";
    want->SetParam("bundleName", bundleName);
    want->SetParam("abilityName", abilityName);
    want->SetParam("adminType", static_cast<int32_t>(AdminType::ENT));
    wants.push_back(want);
    return ERR_OK;
}

int EnterpriseDeviceMgrStubMock::InvokeGetEnabledAdmin(AdminType type, std::vector<std::string> &enabledAdminList)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeGetEnabledAdmin";
    std::string enabledAdmin = "com.edm.test.demo";
    enabledAdminList.push_back(enabledAdmin);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestEnableAdmin(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestEnableAdmin code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    std::vector<std::string> writeArray{"com.edm.test.demo"};
    reply.WriteInt32(writeArray.size());
    reply.WriteStringVector(writeArray);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestMapEnableAdminTwoSuc(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestMapEnableAdminTwoSuc code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    std::vector<std::string> writeArray{"com.edm.test.demo"};
    reply.WriteStringVector(writeArray);

    std::vector<std::string> writeArray2{"set date time policy"};
    reply.WriteStringVector(writeArray2);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicy(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetCallPolicyNumbers(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetCallPolicyNumbers code :" << code;
    code_ = code;
    std::vector<std::string> numbers = {"1111111", "2222222"};
    MessageParcel tempParcel;
    (void)tempParcel.SetMaxCapacity(EdmConstants::MAX_PARCEL_CAPACITY_OF_ASHMEM);
    if (!tempParcel.WriteStringVector(numbers)) {
        reply.WriteInt32(ERR_OK);
        reply.WriteInt32(0);
        return 0;
    }
    size_t dataSize = tempParcel.GetDataSize();
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("TestCallPolicyNumberList", dataSize);
    if (ashmem == nullptr || !ashmem->MapReadAndWriteAshmem()) {
        reply.WriteInt32(ERR_OK);
        reply.WriteInt32(0);
        return 0;
    }
    int32_t offset = 0;
    if (!ashmem->WriteToAshmem(reinterpret_cast<uint8_t *>(tempParcel.GetData()), dataSize, offset)) {
        reply.WriteInt32(ERR_OK);
        reply.WriteInt32(0);
        return 0;
    }
    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(static_cast<int32_t>(dataSize));
    reply.WriteAshmem(ashmem);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicy(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteString(RETURN_STRING);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicyForWriteFileToStream(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetPolicyForWriteFileToStream :" << code;
    int32_t fd = open(TEST_TARGET_PATH.c_str(), O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteFileDescriptor(fd);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicyInstallFail(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestSetPolicyInstallFail code :" << code;
    code_ = code;
    reply.WriteInt32(EdmReturnErrCode::APPLICATION_INSTALL_FAILED);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteBool(true);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicyWithoutBool(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeBoolSendRequestGetPolicyWithoutBool code :"
        << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    // Intentionally omit the bool to simulate a WriteBool failure in the plugin.
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicyForAccountImplicitAdmin(uint32_t code,
    MessageParcel &data, MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeBoolSendRequestGetPolicyForAccountImplicitAdmin code :"
        << code;
    code_ = code;
    interfaceToken_ = data.ReadInterfaceToken();
    int32_t accountId = -1;
    data.ReadInt32(accountId);
    int32_t queryPolicy = -1;
    data.ReadInt32(queryPolicy);
    accountId_ = accountId;
    queryPolicy_ = queryPolicy;
    reply.WriteInt32(ERR_OK);
    reply.WriteBool(true);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestSetPolicyForAccountImplicitAdmin(uint32_t code,
    MessageParcel &data, MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestSetPolicyForAccountImplicitAdmin code :"
        << code;
    code_ = code;
    interfaceToken_ = data.ReadInterfaceToken();
    int32_t accountId = -1;
    data.ReadInt32(accountId);
    bool disallow = false;
    data.ReadBool(disallow);
    accountId_ = accountId;
    disallow_ = disallow;
    reply.WriteInt32(ERR_OK);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestReturnFail(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestReturnFail code :" << code;
    code_ = code;
    // A negative return value makes the IPC layer report a failure.
    return -1;
}

int EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicyForAccountImplicitAdminFail(uint32_t code,
    MessageParcel &data, MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeBoolSendRequestGetPolicyForAccountImplicitAdminFail"
        << " code :" << code;
    code_ = code;
    // A negative return value makes the IPC layer report a failure.
    return -1;
}

int EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetPolicySystemAbnormally(uint32_t code,
    MessageParcel &data, MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeBoolSendRequestGetPolicySystemAbnormally code :"
        << code;
    code_ = code;
    reply.WriteInt32(EdmReturnErrCode::SYSTEM_ABNORMALLY);
    reply.WriteBool(false);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeBoolSendRequestGetFirewallRule(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeBoolSendRequestGetFirewallRule code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(1);
    IPTABLES::DomainFilterRule rule{IPTABLES::Action::INVALID, "321", "www.example.com", IPTABLES::Direction::OUTPUT,
        IPTABLES::Family::IPV4, IPTABLES::LogType::NFLOG};
    IPTABLES::DomainFilterRuleParcel ruleParcel{rule};
    ruleParcel.Marshalling(reply);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetDomainFilterRules(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetDomainFilterRules code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(1);
    IPTABLES::FirewallRule rule{IPTABLES::Direction::INVALID, IPTABLES::Action::INVALID, IPTABLES::Protocol::INVALID,
        "", "", "", "", "", IPTABLES::Family::IPV4, IPTABLES::LogType::NFLOG};
    IPTABLES::FirewallRuleParcel ruleParcel{rule};
    ruleParcel.Marshalling(reply);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeIntSendRequestGetPolicy(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeIntSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(0);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeArrayStringSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteStringVector(std::vector<std::string>{RETURN_STRING});
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetErrPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(EdmReturnErrCode::SYSTEM_ABNORMALLY);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPolicyExceedsMax(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(APPID_MAX_SIZE + 1);
    reply.WriteStringVector(std::vector<std::string>{RETURN_STRING});
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeArrayElementSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteStringVector(std::vector<std::string>{ELEMENT_STRING});
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeArrayEdmElementSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteStringVector(std::vector<std::string>{EDM_ELEMENT_STRING});
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeAppInstanceVectorSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeAppInstanceVectorSendRequestGetPolicy code :" << code;
    code_ = code;
    std::vector<ApplicationInstance> appInstances{
        ApplicationInstance{TEST_APP_IDENTIFIER, TEST_BUNDLE_NAME, TEST_APP_ACCOUNT_ID, TEST_APP_INDEX}
    };
    reply.WriteInt32(ERR_OK);
    if (!ApplicationInstanceHandle::WriteApplicationInstanceVector(reply, appInstances)) {
        GTEST_LOG_(INFO) << "mock InvokeAppInstanceVectorSendRequestGetPolicy write appInstances failed";
        return ERR_PROXY_SENDREQUEST_FAIL;
    }
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeWindowStateVectorSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeWindowStateVectorSendRequestGetPolicy code :" << code;
    code_ = code;
    std::vector<WindowStateInfo> windowStateInfos{
        WindowStateInfo{TEST_WINDOW_ID, WindowState::FOREGROUND, true, TEST_WINDOW_NAME}
    };
    reply.WriteInt32(ERR_OK);
    if (!WindowStateInfoHandle::WriteWindowStateInfoVector(reply, windowStateInfos)) {
        GTEST_LOG_(INFO) << "mock InvokeWindowStateVectorSendRequestGetPolicy write windowStateInfos failed";
        return ERR_PROXY_SENDREQUEST_FAIL;
    }
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeMainWindowStatesVectorSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeMainWindowStatesVectorSendRequestGetPolicy code :"
                     << code;
    code_ = code;
    std::vector<MainWindowStates> mainWindowStates{
        MainWindowStates{TEST_WINDOW_ID, TEST_WINDOW_NAME, WindowState::ACTIVE}
    };
    reply.WriteInt32(ERR_OK);
    if (!MainWindowStatesHandle::WriteMainWindowStatesVector(reply, mainWindowStates)) {
        GTEST_LOG_(INFO) << "mock InvokeMainWindowStatesVectorSendRequestGetPolicy write mainWindowStates failed";
        return ERR_PROXY_SENDREQUEST_FAIL;
    }
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeMainWindowStatesOversizeVectorSendRequestGetPolicy(uint32_t code,
    MessageParcel &data, MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeMainWindowStatesOversizeVectorSendRequestGetPolicy"
                     << " code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteUint32(EdmConstants::DEFAULT_LOOP_MAX_SIZE + 1);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeMainWindowStatesInvalidStateSendRequestGetPolicy(uint32_t code,
    MessageParcel &data, MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeMainWindowStatesInvalidStateSendRequestGetPolicy"
                     << " code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteUint32(1);
    reply.WriteInt32(TEST_WINDOW_ID);
    reply.WriteString(TEST_WINDOW_NAME);
    reply.WriteUint32(static_cast<uint32_t>(WindowState::BACKGROUND) + 1);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestParamError(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(EdmReturnErrCode::PARAM_ERROR);
    reply.WriteString(RETURN_STRING);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeHttpProxySendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeHttpProxySendRequestGetPolicy code :" << code;
    code_ = code;
    OHOS::NetManagerStandard::HttpProxy httpProxy;
    reply.WriteInt32(ERR_OK);
    httpProxy.Marshalling(reply);
    return ERR_OK;
}

int EnterpriseDeviceMgrStubMock::InvokeBluetoothProxySendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeBluetoothProxySendRequestGetPolicy code :" << code;
    EntInfo entInfo;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteString(RETURN_STRING);
    reply.WriteInt32(1);
    reply.WriteInt32(1);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeAccountProxySendRequestAddOsAccount(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeOsAccountProxySendRequestGetPolicy code :" << code;
    OHOS::AccountSA::OsAccountInfo accountInfo;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    accountInfo.SetLocalName(RETURN_STRING);
    accountInfo.Marshalling(reply);
    reply.WriteString(RETURN_STRING);
    reply.WriteString(RETURN_STRING);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeAllowedUsbDevicesSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeAllowedUsbDevicesSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    std::vector<UsbDeviceId> usbDeviceIds;
    UsbDeviceId id1;
    int32_t testVid = 1;
    int32_t testPid = 9;
    id1.SetVendorId(testVid);
    id1.SetProductId(testPid);
    usbDeviceIds.push_back(id1);
    reply.WriteInt32(usbDeviceIds.size());
    std::for_each(usbDeviceIds.begin(), usbDeviceIds.end(), [&](const auto usbDeviceId) {
        usbDeviceId.Marshalling(reply);
    });
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeOddBurnUsbDevicesSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeOddBurnUsbDevicesSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    std::vector<OddBurnUsbDevice> devices;
    OddBurnUsbDevice device;
    device.SetVendorId(1);
    device.SetProductId(9); //产品ID
    device.SetSerial("serial1");
    devices.push_back(device);
    ArrayOddBurnUsbDeviceSerializer::GetInstance()->WriteRawDataToParcel(reply, devices);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeOddBurnUsbDevicesEmptySendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeOddBurnUsbDevicesEmptySendRequestGetPolicy code :"
        << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    std::vector<OddBurnUsbDevice> devices;
    ArrayOddBurnUsbDeviceSerializer::GetInstance()->WriteRawDataToParcel(reply, devices);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeOddBurnUsbDevicesNoMatchSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeOddBurnUsbDevicesNoMatchSendRequestGetPolicy code :"
        << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    std::vector<OddBurnUsbDevice> devices;
    OddBurnUsbDevice device;
    device.SetVendorId(ODD_BURN_NO_MATCH_VENDOR_ID);
    device.SetProductId(ODD_BURN_NO_MATCH_PRODUCT_ID);
    device.SetSerial("other");
    devices.push_back(device);
    ArrayOddBurnUsbDeviceSerializer::GetInstance()->WriteRawDataToParcel(reply, devices);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeOddBurnPolicyMatchSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeOddBurnPolicyMatchSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteBool(true);
    reply.WriteBool(true);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeOddBurnPolicyNoMatchSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeOddBurnPolicyNoMatchSendRequestGetPolicy code :"
        << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteBool(true);
    reply.WriteBool(false);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeOddBurnPolicyEmptySendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeOddBurnPolicyEmptySendRequestGetPolicy code :"
        << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteBool(false);
    reply.WriteBool(false);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeBoolFalseSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeBoolFalseSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteBool(false);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeDisallowedUsbDevicesSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) <<
        "mock EnterpriseDeviceMgrStubMock InvokeDisallowedUsbDevicesSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    std::vector<USB::UsbDeviceType> usbDeviceTypes;
    USB::UsbDeviceType type;
    type.baseClass = BASE_CLASS;
    type.subClass = SUB_CLASS;
    type.protocol = PROTOCOL;
    type.isDeviceType = false;
    usbDeviceTypes.push_back(type);
    reply.WriteInt32(usbDeviceTypes.size());
    std::for_each(usbDeviceTypes.begin(), usbDeviceTypes.end(), [&](const auto usbDeviceType) {
        usbDeviceType.Marshalling(reply);
    });
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeArrayIntSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock InvokeArrayIntSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    std::vector<int32_t> inputData;
    int32_t policyOne = 1;
    int32_t policyTwo = 2;
    inputData.push_back(policyOne);
    inputData.push_back(policyTwo);
    reply.WriteInt32Vector(inputData);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetSuperAdmin(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetSuperAdmin code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteString(RETURN_STRING);
    reply.WriteString(RETURN_STRING);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetOTAUpdatePolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetOTAUpdatePolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    UpdatePolicy updatePolicy;
    updatePolicy.type = UpdatePolicyType::PROHIBIT;
    updatePolicy.version = UPGRADE_VERSION;
    UpdatePolicyUtils::WriteUpdatePolicy(reply, updatePolicy);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetUpgradeResult(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetOTAUpdatePolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    UpgradeResult upgradeResult;
    upgradeResult.status = UpgradeStatus::UPGRADE_FAILURE;
    upgradeResult.version = UPGRADE_VERSION;
    upgradeResult.errorCode = UPGRADE_FAILED_CODE;
    upgradeResult.errorMessage = UPGRADE_FAILED_MESSAGE;
    UpdatePolicyUtils::WriteUpgradeResult(reply, upgradeResult);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetUpdateAuthData(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetUpdateAuthData code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteString(AUTH_DATA);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetPasswordPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetPasswordPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteString("test_complexityReg");
    reply.WriteInt64(1);
    reply.WriteString("test_additionalDescription");
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetCredentialId(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetCredentialId code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteUint64(CREDENTIAL_ID_VALUE);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetCredentialIdFail(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetCredentialIdFail code :" << code;
    code_ = code;
    reply.WriteInt32(EdmReturnErrCode::PARAM_ERROR);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetManagedBrowserPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetManagedBrowserPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    int32_t size = 200;
    reply.WriteInt32(size);
    void* rawData = malloc(size);
    reply.WriteRawData(rawData, size);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetAdmins(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetAdmins code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    int32_t size = 1;
    reply.WriteUint32(size);
    std::shared_ptr<AAFwk::Want> want = std::make_shared<AAFwk::Want>();
    std::string bundleName = "com.edm.test.demo";
    std::string abilityName = "test.ability";
    want->SetParam("bundleName", bundleName);
    want->SetParam("abilityName", abilityName);
    want->SetParam("adminType", static_cast<int32_t>(AdminType::BYOD));
    want->SetParam("enableSource", static_cast<int32_t>(EnableSource::DEPLOY));
    reply.WriteParcelable(want.get());
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestCheckAndGetAdminProvisionInfo(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetAdmins code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteString("com.edm.test.demo");
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeWifiListSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeWifiListSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    std::vector<WifiId> wifiIds;
    WifiId id1;
    std::string testSsid = "wifi_name";
    std::string testBssid = "68:77:24:77:A6:D6";
    id1.SetSsid(testSsid);
    id1.SetBssid(testBssid);
    wifiIds.push_back(id1);
    reply.WriteInt32(wifiIds.size());
    std::for_each(wifiIds.begin(), wifiIds.end(), [&](const auto wifiId) {
        wifiId.Marshalling(reply);
    });
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetInstalledBundleList(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetInstalledBundleList code :" << code;
    code_ = code;
    EdmBundleInfo edmBundleInfo;
    edmBundleInfo.name = "com.edm.test.demo";
    std::vector<EdmBundleInfo> edmBundleInfos;
    edmBundleInfos.emplace_back(edmBundleInfo);

    MessageParcel tempParcel;
    (void)tempParcel.SetMaxCapacity(EdmConstants::MAX_PARCEL_CAPACITY);
    tempParcel.WriteInt32(edmBundleInfos.size());
    for (auto &parcelable : edmBundleInfos) {
        tempParcel.WriteParcelable(&parcelable);
    }
    reply.WriteInt32(ERR_OK);
    size_t dataSize = tempParcel.GetDataSize();
    reply.WriteInt32(static_cast<int32_t>(dataSize));
    reply.WriteRawData(reinterpret_cast<uint8_t *>(tempParcel.GetData()), dataSize);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestSizeError(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestSizeError code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(EDM_MAXREQUESTSIZE);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeNetStatsInfoSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeNetStatsInfoSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    NetStatsInfo netStatsInfo;
    netStatsInfo.Marshalling(reply);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetBundleStorageStats(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetBundleStorageStats code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteUint32(1);
    BundleStorageInfo info;
    info.bundleName = "com.edm.test.demo";
    info.appSize = TEST_APP_SIZE;
    info.dataSize = TEST_DATA_SIZE;
    info.Marshalling(reply);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetBundleStorageStatsMultiple(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock GetBundleStorageStatsMultiple code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteUint32(TEST_BUNDLE_SIZE);
    for (int i = 1; i <= TEST_BUNDLE_SIZE; i++) {
        BundleStorageInfo info;
        info.bundleName = "com.test.app" + std::to_string(i);
        info.appSize = TEST_APP_SIZE * i;
        info.dataSize = TEST_DATA_SIZE * i;
        info.Marshalling(reply);
    }
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetBundleStorageStatsEmpty(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock GetBundleStorageStatsEmpty code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteUint32(0);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetBundleStatsInfos(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetBundleStatsInfos code :" << code;
    code_ = code;

    const int32_t size = 1;
    const int64_t abilityInFgTotalTime = 100;
    const int32_t accountId = 100;

    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(size);
    reply.WriteString("com.test.bundle");
    reply.WriteInt64(abilityInFgTotalTime);
    reply.WriteInt32(accountId);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetCallLogs(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetCallLogs code :" << code;
    code_ = code;

    const int32_t count = 2;
    constexpr int64_t baseCreateTime = 1700000000;
    constexpr int64_t baseBeginTime = 1700000010;
    constexpr int64_t baseEndTime = 1700000020;
    MessageParcel tempParcel;
    tempParcel.WriteInt32(count);
    for (int32_t i = 0; i < count; ++i) {
        tempParcel.WriteInt64(baseCreateTime + i);
        tempParcel.WriteInt64(baseBeginTime + i);
        tempParcel.WriteInt64(baseEndTime + i);
        tempParcel.WriteBool(i == 0);
        tempParcel.WriteInt32(i);
        tempParcel.WriteString("1380013800" + std::to_string(i));
    }
    size_t dataSize = tempParcel.GetDataSize();
    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(static_cast<int32_t>(dataSize));
    reply.WriteRawData(reinterpret_cast<const void *>(tempParcel.GetData()), dataSize);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetCallLogsEmpty(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetCallLogsEmpty code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(0);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSendRequestGetCallLogsInvalidSize(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSendRequestGetCallLogsInvalidSize code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(-1);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeNetStatsInfoSendRequestOverMaxSize(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeNetStatsInfoSendRequestOverMaxSize code :" << code;
    code_ = code;

    reply.WriteInt32(ERR_OK);
    uint32_t overMaxSize = EdmConstants::POLICIES_MAX_SIZE + 1;
    reply.WriteUint32(overMaxSize);
    for (uint32_t i = 1; i <= overMaxSize; i++) {
        BundleStorageInfo info;
        info.bundleName = "com.test.app" + std::to_string(i);
        info.appSize = TEST_APP_SIZE * i;
        info.dataSize = TEST_DATA_SIZE * i;
        info.Marshalling(reply);
    }
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeExternalStorageDeviceInfosSendRequestGetPolicy(uint32_t code,
    MessageParcel &data, MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) <<
        "mock EnterpriseDeviceMgrStubMock InvokeExternalStorageDeviceInfosSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    std::vector<ExternalStorageDeviceInfo> deviceInfos;
    ExternalStorageDeviceInfo info;
    info.type = static_cast<int32_t>(DiskType::USB_FLASH);
    info.devicePath = "/dev/block/sda1";
    info.volumeId = "volume_1";
    info.mountStatus = true;
    info.vendorId = 1;
    info.productId = 9; //表示产品ID
    info.serial = "serial_1";
    deviceInfos.push_back(info);
    reply.WriteUint32(deviceInfos.size());
    std::for_each(deviceInfos.begin(), deviceInfos.end(), [&](const auto deviceInfo) {
        deviceInfo.Marshalling(reply);
    });
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokePatchInfoSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokePatchInfoSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    PatchInfo info;
    info.name = "patch_ut";
    info.accountName = "system";
    info.installTime = TEST_PATCH_INSTALL_TIME;
    info.description.headers = {"Security"};
    PatchDescriptionBody body;
    body.title = "Critical Fix";
    body.contents = {"Fix CVE-2026-0001"};
    info.description.bodies = {body};
    reply.WriteUint32(1);
    info.Marshalling(reply);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokePatchInfoEmptyListSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokePatchInfoEmptyListSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteUint32(0);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokePatchInfoInterfaceUnsupportedSendRequestGetPolicy(uint32_t code,
    MessageParcel &data, MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) <<
        "mock EnterpriseDeviceMgrStubMock InvokePatchInfoInterfaceUnsupportedSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(EdmReturnErrCode::INTERFACE_UNSUPPORTED);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokePatchInfoOverMaxSizeSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) <<
        "mock EnterpriseDeviceMgrStubMock InvokePatchInfoOverMaxSizeSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteUint32(EdmConstants::PATCH_INFO_MAX_SIZE + 1);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokePatchInfoUnmarshallFailSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) <<
        "mock EnterpriseDeviceMgrStubMock InvokePatchInfoUnmarshallFailSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteUint32(1);
    reply.WriteString("incomplete_patch");
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSharedPathListSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSharedPathListSendRequestGetPolicy code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    PathSharedData sharedData;
    sharedData.shareName = "share_test";
    sharedData.shareUri = "file:///data/service/share_test";
    reply.WriteUint32(1);
    sharedData.Marshalling(reply);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSharedPathListSendRequestGetPolicyFail(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSharedPathListSendRequestGetPolicyFail code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_PROXY_SENDREQUEST_FAIL);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSharedPathListSendRequestGetPolicyOverLimit(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSharedPathListSendRequestGetPolicyOverLimit code :"
                     << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteUint32(SHARED_PATH_MAX_COUNT + 1);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSmsMessagesSendRequestGetPolicy(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSmsMessagesSendRequestGetPolicy code :" << code;
    code_ = code;
    const int32_t count = 1;
    MessageParcel tempParcel;
    tempParcel.WriteInt32(count);
    SmsMessageInfo smsInfo;
    smsInfo.slotId = 0;
    smsInfo.telephoneNumber = "13800000000";
    smsInfo.content = "hello";
    smsInfo.timer = TEST_TIMER;
    smsInfo.isSender = true;
    smsInfo.Marshalling(tempParcel);
    size_t dataSize = tempParcel.GetDataSize();
    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(static_cast<int32_t>(dataSize));
    reply.WriteRawData(reinterpret_cast<const void *>(tempParcel.GetData()), dataSize);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSmsMessagesSendRequestGetPolicyFail(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSmsMessagesSendRequestGetPolicyFail code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_PROXY_SENDREQUEST_FAIL);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSharedPathListSendRequestGetPolicyEmpty(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSharedPathListSendRequestGetPolicyEmpty code :" << code;
    code_ = code;
    reply.WriteInt32(ERR_OK);
    reply.WriteUint32(0);
    return 0;
}

int EnterpriseDeviceMgrStubMock::InvokeSharedPathListSendRequestGetPolicyMaxCount(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    GTEST_LOG_(INFO) << "mock EnterpriseDeviceMgrStubMock InvokeSharedPathListSendRequestGetPolicyMaxCount code :"
                     << code;
    code_ = code;
    (void)reply.SetMaxCapacity(EdmConstants::MAX_PARCEL_CAPACITY);
    reply.WriteInt32(ERR_OK);
    reply.WriteUint32(SHARED_PATH_MAX_COUNT);
    for (uint32_t i = 0; i < SHARED_PATH_MAX_COUNT; ++i) {
        PathSharedData sharedData;
        sharedData.shareName = "s" + std::to_string(i);
        sharedData.shareUri = "u" + std::to_string(i);
        sharedData.Marshalling(reply);
    }
    return 0;
}
} // namespace EDM
} // namespace OHOS
