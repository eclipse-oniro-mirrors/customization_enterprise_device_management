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

#include "js_enterprise_admin_extension.h"

#include <string>

#include "ability_handler.h"
#include "edm_log.h"
#include "enterprise_admin_extension.h"
#include "enterprise_admin_stub_impl.h"
#include "js_enterprise_admin_extension_context.h"
#include "js_runtime.h"
#include "js_runtime_utils.h"
#include "runtime.h"
#include "cJSON.h"
#include "cjson_check.h"
#include "startup_scene.h"

namespace OHOS {
namespace EDM {
constexpr size_t JS_NAPI_ARGC_ZERO = 0;
constexpr size_t JS_NAPI_ARGC_ONE = 1;
constexpr size_t JS_NAPI_ARGC_TWO = 2;
constexpr size_t JS_NAPI_ARGC_THREE = 3;

napi_value AttachEnterpriseAdminExtensionContext(napi_env env, void* value, void*)
{
    EDMLOGI("AttachEnterpriseAdminExtensionContext called");
    if (value == nullptr) {
        EDMLOGI("null value");
        return nullptr;
    }
    auto ptr = reinterpret_cast<std::weak_ptr<EnterpriseAdminExtensionContext>*>(value)->lock();
    if (ptr == nullptr) {
        EDMLOGI("null ptr");
        return nullptr;
    }
    napi_value object = CreateJsEnterpriseAdminExtensionContext(env, ptr);
    if (object == nullptr) {
        EDMLOGE("null object");
    }
    auto sysModule = AbilityRuntime::JsRuntime::LoadSystemModuleByEngine(env,
        "enterprise.EnterpriseAdminExtensionContext", &object, JS_NAPI_ARGC_ONE);
    if (sysModule == nullptr) {
        EDMLOGI("null sysModule");
        return nullptr;
    }
    auto contextObj = sysModule->GetNapiValue();
    napi_coerce_to_native_binding_object(
        env, contextObj, AbilityRuntime::DetachCallbackFunc, AttachEnterpriseAdminExtensionContext, value, nullptr);
    auto workContext = new (std::nothrow) std::weak_ptr<EnterpriseAdminExtensionContext>(ptr);
    auto status = napi_wrap(env, contextObj, workContext,
        [](napi_env, void * data, void *) {
            EDMLOGI("Finalizer for weak_ptr form extension context is called");
            delete static_cast<std::weak_ptr<EnterpriseAdminExtensionContext> *>(data);
        },
        nullptr, nullptr);
    if (status != napi_ok) {
        EDMLOGI("wrap context failed: %{public}d", status);
        delete workContext;
        return nullptr;
    }
    return contextObj;
}

JsEnterpriseAdminExtension* JsEnterpriseAdminExtension::Create(const std::unique_ptr<AbilityRuntime::Runtime>& runtime)
{
    return new JsEnterpriseAdminExtension(static_cast<AbilityRuntime::JsRuntime&>(*runtime));
}

JsEnterpriseAdminExtension::JsEnterpriseAdminExtension(AbilityRuntime::JsRuntime& jsRuntime) : jsRuntime_(jsRuntime) {}
JsEnterpriseAdminExtension::~JsEnterpriseAdminExtension()
{
    EDMLOGI("Js enterprise admin extension destructor.");
    jsRuntime_.FreeNativeReference(std::move(jsObj_));
    jsRuntime_.FreeNativeReference(std::move(shellContextRef_));
}

void JsEnterpriseAdminExtension::Init(const std::shared_ptr<AppExecFwk::AbilityLocalRecord>& record,
    const std::shared_ptr<AppExecFwk::OHOSApplication>& application,
    std::shared_ptr<AppExecFwk::AbilityHandler>& handler,
    const sptr<IRemoteObject>& token)
{
    EnterpriseAdminExtension::Init(record, application, handler, token);
    std::string srcPath;
    GetSrcPath(srcPath);
    if (srcPath.empty()) {
        EDMLOGE("JsEnterpriseAdminExtension Failed to get srcPath");
        return;
    }

    std::string moduleName(Extension::abilityInfo_->moduleName);
    moduleName.append("::").append(abilityInfo_->name);
    EDMLOGI("JsEnterpriseAdminExtension::Init moduleName:%{public}s,srcPath:%{public}s.",
        moduleName.c_str(), srcPath.c_str());
    AbilityRuntime::HandleScope handleScope(jsRuntime_);
    auto env = jsRuntime_.GetNapiEnv();

    jsObj_ = jsRuntime_.LoadModule(moduleName, srcPath, abilityInfo_->hapPath,
        Extension::abilityInfo_->compileMode == AbilityRuntime::CompileMode::ES_MODULE);
    if (jsObj_ == nullptr) {
        EDMLOGI("JsEnterpriseAdminExtension Failed to get jsObj_");
        return;
    }

    napi_value obj = jsObj_->GetNapiValue();
    if (!AbilityRuntime::CheckTypeForNapiValue(env, obj, napi_object)) {
        EDMLOGI("jsObj_ is null");
        return;
    }

    BindContext(env, obj);
}

void JsEnterpriseAdminExtension::BindContext(napi_env env, napi_value obj)
{
    auto context = GetContext();
    if (context == nullptr) {
        EDMLOGE("JsEnterpriseAdminExtension Failed to get context");
        return;
    }
    EDMLOGI("JsEnterpriseAdminExtension::BindContext CreateJsEnterpriseAdminExtensionContext.");
    napi_value contextObj = CreateJsEnterpriseAdminExtensionContext(env, context);
    shellContextRef_ = AbilityRuntime::JsRuntime::LoadSystemModuleByEngine(env,
        "enterprise.EnterpriseAdminExtensionContext", &contextObj, JS_NAPI_ARGC_ONE);
    if (shellContextRef_ == nullptr) {
        EDMLOGE("BindContext LoadSystemModule null");
        return;
    }

    contextObj = shellContextRef_->GetNapiValue();
    if (!AbilityRuntime::CheckTypeForNapiValue(env, contextObj, napi_object)) {
        EDMLOGE("get context failed");
        return;
    }
    auto workContext = new (std::nothrow) std::weak_ptr<EnterpriseAdminExtensionContext>(context);
    napi_coerce_to_native_binding_object(
        env, contextObj, AbilityRuntime::DetachCallbackFunc,
        AttachEnterpriseAdminExtensionContext, workContext, nullptr);

    context->Bind(jsRuntime_, shellContextRef_.get());
    napi_set_named_property(env, obj, "context", contextObj);

    auto status = napi_wrap(env, contextObj, workContext,
        [](napi_env env, void* data, void*) {
            EDMLOGI("Finalizer for weak_ptr service extension context is called");
            delete static_cast<std::weak_ptr<EnterpriseAdminExtensionContext>*>(data);
        }, nullptr, nullptr);
    if (status != napi_ok) {
        EDMLOGE("wrap context fail: %{public}d", status);
        delete workContext;
    }

    EDMLOGI("JsEnterpriseAdminExtension::BindContext end.");
}

void JsEnterpriseAdminExtension::OnStart(const AAFwk::Want& want)
{
    EDMLOGI("JsEnterpriseAdminExtension OnStart begin");
    AbilityRuntime::Extension::OnStart(want);
    auto task = [this]() {
        CallObjectMethod("onStart", nullptr, JS_NAPI_ARGC_ZERO);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnStop()
{
    AbilityRuntime::Extension::OnStop();
    EDMLOGI("JsEnterpriseAdminExtension %{public}s end.", __func__);
}

sptr<IRemoteObject> JsEnterpriseAdminExtension::OnConnect(const AAFwk::Want& want)
{
    AbilityRuntime::Extension::OnConnect(want);
    EDMLOGI("EnterpriseAdminExtension %{public}s begin.", __func__);
    sptr<EnterpriseAdminStubImpl> remoteObject = new (std::nothrow) EnterpriseAdminStubImpl(
        std::static_pointer_cast<JsEnterpriseAdminExtension>(shared_from_this()));

    if (remoteObject == nullptr) {
        EDMLOGI("OnConnect get null");
        return remoteObject;
    }
    EDMLOGI("JsEnterpriseAdminExtension %{public}s end. ", __func__);
    return remoteObject->AsObject();
}

void JsEnterpriseAdminExtension::OnDisconnect(const AAFwk::Want& want)
{
    EDMLOGI("JsEnterpriseAdminExtension %{public}s begin.", __func__);
    AbilityRuntime::Extension::OnDisconnect(want);
}

void JsEnterpriseAdminExtension::OnAdmin(uint32_t code)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnAdmin: %{public}u", code);
    std::string functionName;
    if (code == IEnterpriseAdmin::COMMAND_ON_ADMIN_ENABLED) { // LCOV_EXCL_BR_LINE
        functionName = "onAdminEnabled";
    } else if (code == IEnterpriseAdmin::COMMAND_ON_ADMIN_DISABLED) { // LCOV_EXCL_BR_LINE
        functionName = "onAdminDisabled";
    } else {
        return;
    }
    auto task = [functionName, this]() {
        CallObjectMethod(functionName.c_str(), nullptr, JS_NAPI_ARGC_ZERO);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnDeviceAdmin(uint32_t code, const std::string &bundleName)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnDeviceAdmin: %{public}u", code);
    std::string functionName;
    if (code == IEnterpriseAdmin::COMMAND_ON_DEVICE_ADMIN_ENABLED) { // LCOV_EXCL_BR_LINE
        functionName = "onDeviceAdminEnabled";
    } else if (code == IEnterpriseAdmin::COMMAND_ON_DEVICE_ADMIN_DISABLED) { // LCOV_EXCL_BR_LINE
        functionName = "onDeviceAdminDisabled";
    } else {
        return;
    }
    auto task = [functionName, bundleName, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_handle_scope scope = nullptr;
        auto status = napi_open_handle_scope(env, &scope);
        if (status != napi_ok || scope == nullptr) {
            EDMLOGE("OnDeviceAdminEnabled failed to open handle scope, status=%{public}d", status);
            return;
        }
        napi_value argv[] = { AbilityRuntime::CreateJsValue(env, bundleName) };
        CallObjectMethod(functionName.c_str(), argv, JS_NAPI_ARGC_ONE);
        napi_close_handle_scope(env, scope);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnBundle(uint32_t code, const std::string &bundleName, int32_t accountId)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnBundle: %{public}u", code);
    std::string functionName;
    if (code == IEnterpriseAdmin::COMMAND_ON_BUNDLE_ADDED) { // LCOV_EXCL_BR_LINE
        functionName = "onBundleAdded";
    } else if (code == IEnterpriseAdmin::COMMAND_ON_BUNDLE_REMOVED) { // LCOV_EXCL_BR_LINE
        functionName = "onBundleRemoved";
    } else if (code == IEnterpriseAdmin::COMMAND_ON_BUNDLE_UPDATED) { // LCOV_EXCL_BR_LINE
        functionName = "onBundleUpdated";
    } else {
        return;
    }
    auto task = [functionName, bundleName, accountId, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_handle_scope scope = nullptr;
        auto status = napi_open_handle_scope(env, &scope);
        if (status != napi_ok || scope == nullptr) {
            EDMLOGE("OnBundleAdded failed to open handle scope, status=%{public}d", status);
            return;
        }
        napi_value argv[] = { AbilityRuntime::CreateJsValue(env, bundleName),
            AbilityRuntime::CreateJsValue(env, accountId) };
        CallObjectMethod(functionName.c_str(), argv, JS_NAPI_ARGC_TWO);
        napi_close_handle_scope(env, scope);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnApp(uint32_t code, const std::string &bundleName)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnApp: %{public}u", code);
    std::string functionName;
    if (code == IEnterpriseAdmin::COMMAND_ON_APP_START) { // LCOV_EXCL_BR_LINE
        functionName = "onAppStart";
    } else if (code == IEnterpriseAdmin::COMMAND_ON_APP_STOP) { // LCOV_EXCL_BR_LINE
        functionName = "onAppStop";
    } else {
        return;
    }
    auto task = [functionName, bundleName, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_handle_scope scope = nullptr;
        auto status = napi_open_handle_scope(env, &scope);
        if (status != napi_ok || scope == nullptr) {
            EDMLOGE("OnAppStart failed to open handle scope, status=%{public}d", status);
            return;
        }
        napi_value argv[] = { AbilityRuntime::CreateJsValue(env, bundleName) };
        CallObjectMethod(functionName.c_str(), argv, JS_NAPI_ARGC_ONE);
        napi_close_handle_scope(env, scope);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnSystemUpdate(const UpdateInfo &updateInfo)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnSystemUpdate");
    auto task = [updateInfo, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_handle_scope scope = nullptr;
        auto status = napi_open_handle_scope(env, &scope);
        if (status != napi_ok || scope == nullptr) {
            EDMLOGE("OnSystemUpdate failed to open handle scope, status=%{public}d", status);
            return;
        }
        napi_value argv[] = { CreateUpdateInfoObject(env, updateInfo) };
        CallObjectMethod("onSystemUpdate", argv, JS_NAPI_ARGC_ONE);
        napi_close_handle_scope(env, scope);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnAccount(uint32_t code, const int32_t accountId, const int32_t oldAccountId)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnAccount: code=%{public}u accountId=%{public}d "
        "oldAccountId=%{public}d", code, accountId, oldAccountId);
    std::string functionName;
    if (code == IEnterpriseAdmin::COMMAND_ON_ACCOUNT_ADDED) { // LCOV_EXCL_BR_LINE
        functionName = "onAccountAdded";
    } else if (code == IEnterpriseAdmin::COMMAND_ON_ACCOUNT_SWITCHED) { // LCOV_EXCL_BR_LINE
        functionName = "onAccountSwitched";
    } else if (code == IEnterpriseAdmin::COMMAND_ON_ACCOUNT_REMOVED) { // LCOV_EXCL_BR_LINE
        functionName = "onAccountRemoved";
    } else {
        return;
    }
    // 账号切换事件支持双参数重载；旧实现仅声明accountId入参，需按形参个数区分，避免切出账号被误当作切入账号
    bool isAccountSwitched = code == IEnterpriseAdmin::COMMAND_ON_ACCOUNT_SWITCHED;
    auto task = [functionName, accountId, oldAccountId, isAccountSwitched, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_handle_scope scope = nullptr;
        auto status = napi_open_handle_scope(env, &scope);
        if (status != napi_ok || scope == nullptr) {
            EDMLOGE("OnAccount failed to open handle scope, status=%{public}d", status);
            return;
        }
        if (isAccountSwitched) {
            EDMLOGI("OnAccount: %{public}s dispatch with from-to args", functionName.c_str());
            // onAccountSwitched(fromAccountId, toAccountId)：先切出账号，后切入账号；
            // 旧单参实现的函数会自动忽略多余的切出账号参数，无需按形参个数区分
            napi_value argv[] = { AbilityRuntime::CreateJsValue(env, oldAccountId),
                                  AbilityRuntime::CreateJsValue(env, accountId) };
            CallObjectMethod(functionName.c_str(), argv, JS_NAPI_ARGC_TWO);
        } else {
            napi_value argv[] = { AbilityRuntime::CreateJsValue(env, accountId) };
            CallObjectMethod(functionName.c_str(), argv, JS_NAPI_ARGC_ONE);
        }
        napi_close_handle_scope(env, scope);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnKioskMode(uint32_t code, const std::string &bundleName, int32_t accountId)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnKioskMode: %{public}u", code);
    std::string functionName;
    if (code == IEnterpriseAdmin::COMMAND_ON_KIOSK_MODE_ENTERING) { // LCOV_EXCL_BR_LINE
        functionName = "onKioskModeEntering";
    } else if (code == IEnterpriseAdmin::COMMAND_ON_KIOSK_MODE_EXITING) { // LCOV_EXCL_BR_LINE
        functionName = "onKioskModeExiting";
    } else {
        return;
    }
    auto task = [functionName, bundleName, accountId, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_handle_scope scope = nullptr;
        auto status = napi_open_handle_scope(env, &scope);
        if (status != napi_ok || scope == nullptr) {
            EDMLOGE("OnKioskModeEntering failed to open handle scope, status=%{public}d", status);
            return;
        }
        napi_value argv[] = { AbilityRuntime::CreateJsValue(env, bundleName),
                              AbilityRuntime::CreateJsValue(env, accountId) };
        CallObjectMethod(functionName.c_str(), argv, JS_NAPI_ARGC_TWO);
        napi_close_handle_scope(env, scope);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnMarketAppsInstallStatusChanged(const std::string &bundleName, int32_t status)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnMarketAppsInstallStatusChanged");
    auto task = [bundleName, status, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_handle_scope scope = nullptr;
        auto napiStatus = napi_open_handle_scope(env, &scope);
        if (napiStatus != napi_ok || scope == nullptr) {
            EDMLOGE("OnMarketAppsInstallStatusChanged failed to open handle scope, status=%{public}d", napiStatus);
            return;
        }
        napi_value argv[] = { AbilityRuntime::CreateJsValue(env, bundleName),
                              CreateInstallationResultObject(env, bundleName, status) };
        CallObjectMethod("onMarketAppInstallResult", argv, JS_NAPI_ARGC_TWO);
        napi_close_handle_scope(env, scope);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnInhouseAppsInstallStatusChanged(
    const std::string &bundleName, int32_t accountId, int32_t status)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnInhouseAppsInstallStatusChanged");
    auto task = [bundleName, accountId, status, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_handle_scope scope = nullptr;
        auto napiStatus = napi_open_handle_scope(env, &scope);
        if (napiStatus != napi_ok || scope == nullptr) {
            EDMLOGE("OnInhouseAppsInstallStatusChanged failed to open handle scope, status=%{public}d", napiStatus);
            return;
        }
        napi_value argv[] = { AbilityRuntime::CreateJsValue(env, bundleName),
                              AbilityRuntime::CreateJsValue(env, accountId),
                              CreateInstallationResultObject(env, bundleName, status) };
        CallObjectMethod("onInhouseAppInstallResult", argv, JS_NAPI_ARGC_THREE);
        napi_close_handle_scope(env, scope);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnVirtualAppInstallResult(const std::string &bundleName, int32_t accountId,
    int32_t status, const std::string &errMsg)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnVirtualAppInstallResult status=%{public}d, errMsgLen=%{public}zu",
        status, errMsg.size());
    auto task = [bundleName, accountId, status, errMsg, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_handle_scope scope = nullptr;
        auto napiStatus = napi_open_handle_scope(env, &scope);
        if (napiStatus != napi_ok || scope == nullptr) {
            EDMLOGE("OnVirtualAppInstallResult failed to open handle scope, status=%{public}d", napiStatus);
            return;
        }
        napi_value argv[] = { AbilityRuntime::CreateJsValue(env, bundleName),
                              AbilityRuntime::CreateJsValue(env, accountId),
                              CreateInstallationResultObject(env, bundleName, status, errMsg) };
        CallObjectMethod("onVirtualAppInstallResult", argv, JS_NAPI_ARGC_THREE);
        napi_close_handle_scope(env, scope);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnLogCollected(bool isSuccess)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnLogCollected");
    auto task = [isSuccess, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_handle_scope scope = nullptr;
        auto status = napi_open_handle_scope(env, &scope);
        if (status != napi_ok || scope == nullptr) {
            EDMLOGE("OnLogCollected failed to open handle scope, status=%{public}d", status);
            return;
        }
        napi_value argv[] = { CreateResultObject(env, isSuccess ? 0 : -1) };
        CallObjectMethod("onLogCollected", argv, JS_NAPI_ARGC_ONE);
        napi_close_handle_scope(env, scope);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnKeyEvent(const std::string &event)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnKeyEvent");
    OHOS::EDM::KeyEvent keyEventInfo;
    if (ParseKeyEventInfo(event, keyEventInfo)) {
        auto task = [keyEventInfo, this]() {
            auto env = jsRuntime_.GetNapiEnv();
            napi_handle_scope scope = nullptr;
            auto status = napi_open_handle_scope(env, &scope);
            if (status != napi_ok || scope == nullptr) {
                EDMLOGE("OnKeyEvent failed to open handle scope, status=%{public}d", status);
                return;
            }
            napi_value argv[] = { CreateKeyEventInfoObject(env, keyEventInfo)};
            CallObjectMethod("onKeyEvent", argv, JS_NAPI_ARGC_ONE);
            napi_close_handle_scope(env, scope);
        };
        handler_->PostTask(task);
    };
}

bool JsEnterpriseAdminExtension::ParseKeyEventInfo(const std::string &jsonString, OHOS::EDM::KeyEvent &keyEventInfo)
{
    EDMLOGI("JsEnterpriseAdminExtension::ParseKeyEventInfo");
    cJSON* root = cJSON_Parse(jsonString.c_str());
    if (root == nullptr) {
        EDMLOGE("Failed to parse JSON string");
        return false;
    }

    cJSON *actionTime = cJSON_GetObjectItem(root, "actionTime");
    cJSON *keyCode = cJSON_GetObjectItem(root, "keyCode");
    cJSON *keyAction = cJSON_GetObjectItem(root, "keyAction");
    cJSON *keyItems = cJSON_GetObjectItem(root, "keyItems");

    if (!cJSON_IsNumber(actionTime) || !cJSON_IsNumber(keyCode) || !cJSON_IsNumber(keyAction) ||
        !cJSON_IsArray(keyItems)) {
        EDMLOGE("Invalid JSON structure");
        cJSON_Delete(root);
        return false;
    }
    keyEventInfo.actionTime = actionTime->valuedouble;
    keyEventInfo.keyCode = keyCode->valueint;
    if (keyAction->valueint == static_cast<int32_t>(OHOS::EDM::KeyAction::DOWN) ||
        keyAction->valueint == static_cast<int32_t>(OHOS::EDM::KeyAction::UP)) {
        keyEventInfo.keyAction = static_cast<OHOS::EDM::KeyAction>(keyAction->valueint);
    } else {
        keyEventInfo.keyAction = OHOS::EDM::KeyAction::UNKNOWN;
        EDMLOGW("Invalid keyAction value: %{public}d", keyAction->valueint);
    }

    cJSON *keyItem;
    cJSON_ArrayForEach(keyItem, keyItems) {
        cJSON *pressed = cJSON_GetObjectItem(keyItem, "pressed");
        cJSON *keyCodeItem = cJSON_GetObjectItem(keyItem, "keyCode");
        cJSON *downTime = cJSON_GetObjectItem(keyItem, "downTime");

        if (!cJSON_IsNumber(pressed) || !cJSON_IsNumber(keyCodeItem) || !cJSON_IsNumber(downTime)) {
            EDMLOGE("Invalid JSON structure");
            cJSON_Delete(root);
            return false;
        }
        KeyEventItem KeyItemStruct;
        KeyItemStruct.pressed = pressed->valueint;
        KeyItemStruct.keyCode = keyCodeItem->valueint;
        KeyItemStruct.downTime = downTime->valuedouble;

        keyEventInfo.keyItems.push_back(KeyItemStruct);
    }
    cJSON_Delete(root);
    return true;
}

napi_value JsEnterpriseAdminExtension::CreateKeyEventInfoObject(napi_env env, const OHOS::EDM::KeyEvent &keyEventInfo)
{
    napi_value nKeyEventInfo = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nKeyEventInfo));

    napi_value nActionTime = nullptr;
    NAPI_CALL(env, napi_create_int64(env, keyEventInfo.actionTime, &nActionTime));
    NAPI_CALL(env, napi_set_named_property(env, nKeyEventInfo, "actionTime", nActionTime));

    napi_value nKeyCode = nullptr;
    NAPI_CALL(env, napi_create_int32(env, keyEventInfo.keyCode, &nKeyCode));
    NAPI_CALL(env, napi_set_named_property(env, nKeyEventInfo, "keyCode", nKeyCode));

    napi_value nKeyAction = nullptr;
    NAPI_CALL(env, napi_create_int32(env, static_cast<int32_t>(keyEventInfo.keyAction), &nKeyAction));
    NAPI_CALL(env, napi_set_named_property(env, nKeyEventInfo, "keyAction", nKeyAction));

    napi_value nKeyItems = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, keyEventInfo.keyItems.size(), &nKeyItems));

    for (size_t i = 0; i < keyEventInfo.keyItems.size(); ++i) {
        const KeyEventItem &keyItem = keyEventInfo.keyItems[i];

        napi_value nKeyItem = nullptr;
        NAPI_CALL(env, napi_create_object(env, &nKeyItem));

        napi_value nPressed = nullptr;
        NAPI_CALL(env, napi_get_boolean(env, keyItem.pressed, &nPressed));
        NAPI_CALL(env, napi_set_named_property(env, nKeyItem, "pressed", nPressed));

        napi_value nKeyCodeItem = nullptr;
        NAPI_CALL(env, napi_create_int32(env, keyItem.keyCode, &nKeyCodeItem));
        NAPI_CALL(env, napi_set_named_property(env, nKeyItem, "keyCode", nKeyCodeItem));

        napi_value nDownTime = nullptr;
        NAPI_CALL(env, napi_create_int64(env, keyItem.downTime, &nDownTime));
        NAPI_CALL(env, napi_set_named_property(env, nKeyItem, "downTime", nDownTime));

        NAPI_CALL(env, napi_set_element(env, nKeyItems, i, nKeyItem));
    }
    NAPI_CALL(env, napi_set_named_property(env, nKeyEventInfo, "keyItems", nKeyItems));
    return nKeyEventInfo;
}

void JsEnterpriseAdminExtension::OnStartupGuideCompleted(int32_t iType)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnStartupGuideCompleted");
    if (iType < 0) {
        EDMLOGE("JsEnterpriseAdminExtension::OnStartupGuideCompleted iType is unexpect");
        return;
    }
    uint32_t type = static_cast<uint32_t>(iType);
    if (type & (1 << static_cast<uint32_t>(StartupScene::USER_SETUP))) {
        auto task = [type, this]() {
            auto env = jsRuntime_.GetNapiEnv();
            napi_value argv[] = { AbilityRuntime::CreateJsValue(env,
                static_cast<int32_t>(StartupScene::USER_SETUP)) };
            CallObjectMethod("onStartupGuideCompleted", argv, JS_NAPI_ARGC_ONE);
        };
        handler_->PostTask(task);
    }
    if (type & (1 << static_cast<uint32_t>(StartupScene::OTA))) {
        auto task = [type, this]() {
            auto env = jsRuntime_.GetNapiEnv();
            napi_value argv[] = { AbilityRuntime::CreateJsValue(env,
                static_cast<int32_t>(StartupScene::OTA)) };
            CallObjectMethod("onStartupGuideCompleted", argv, JS_NAPI_ARGC_ONE);
        };
        handler_->PostTask(task);
    }
    if (type & (1 << static_cast<uint32_t>(StartupScene::DEVICE_PROVISION))) {
        auto task = [type, this]() {
            auto env = jsRuntime_.GetNapiEnv();
            napi_value argv[] = { AbilityRuntime::CreateJsValue(env,
                static_cast<int32_t>(StartupScene::DEVICE_PROVISION)) };
            CallObjectMethod("onStartupGuideCompleted", argv, JS_NAPI_ARGC_ONE);
        };
        handler_->PostTask(task);
    }
}

void JsEnterpriseAdminExtension::OnDeviceBootCompleted()
{
    EDMLOGI("JsEnterpriseAdminExtension::OnDeviceBootCompleted");
    auto task = [this]() {
        CallObjectMethod("onDeviceBootCompleted", nullptr, JS_NAPI_ARGC_ZERO);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnAdminPolicyChanged(const PolicyChangedEvent &policyChangedEvent)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnAdminPolicyChanged");
    auto task = [policyChangedEvent, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_value argv[] = { CreatePolicyChangedEvent(env, policyChangedEvent) };
        CallObjectMethod("onAdminPolicyChanged", argv, JS_NAPI_ARGC_ONE);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnUnmountExternalStorageDevice(const ExternalStorageDeviceInfo &deviceInfo)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnUnmountExternalStorageDevice");
    auto task = [deviceInfo, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_value argv[] = { CreateExternalStorageDeviceInfoObject(env, deviceInfo) };
        CallObjectMethod("onUnmountExternalStorageDevice", argv, JS_NAPI_ARGC_ONE);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnPasswordFailed(int32_t cumulativeFailedCount, int32_t userId)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnPasswordFailed count=%{public}d userId=%{public}d",
        cumulativeFailedCount, userId);
    auto task = [cumulativeFailedCount, userId, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_value argv[] = { AbilityRuntime::CreateJsValue(env, cumulativeFailedCount),
            AbilityRuntime::CreateJsValue(env, userId) };
        CallObjectMethod("onPasswordFailed", argv, JS_NAPI_ARGC_TWO);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnNotificationReceived(const NotificationReceivedInfo &info)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnNotificationReceived bundleName=%{public}s", info.bundleName.c_str());
    auto task = [info, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_value argv[] = { CreateNotificationReceivedInfoObject(env, info) };
        CallObjectMethod("onNotificationReceived", argv, JS_NAPI_ARGC_ONE);
    };
    handler_->PostTask(task);
}

napi_value JsEnterpriseAdminExtension::CreateNotificationReceivedInfoObject(napi_env env,
    const NotificationReceivedInfo &info)
{
    napi_value nInfo = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nInfo));

    napi_value nHashCode = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, info.hashCode.c_str(), NAPI_AUTO_LENGTH, &nHashCode));
    NAPI_CALL(env, napi_set_named_property(env, nInfo, "hashCode", nHashCode));

    napi_value nBundleName = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, info.bundleName.c_str(), NAPI_AUTO_LENGTH, &nBundleName));
    NAPI_CALL(env, napi_set_named_property(env, nInfo, "bundleName", nBundleName));

    napi_value nAppIndex = nullptr;
    NAPI_CALL(env, napi_create_int32(env, info.appIndex, &nAppIndex));
    NAPI_CALL(env, napi_set_named_property(env, nInfo, "appIndex", nAppIndex));

    napi_value nAppName = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, info.appName.c_str(), NAPI_AUTO_LENGTH, &nAppName));
    NAPI_CALL(env, napi_set_named_property(env, nInfo, "appName", nAppName));

    napi_value nSlotType = nullptr;
    NAPI_CALL(env, napi_create_int32(env, info.slotType, &nSlotType));
    NAPI_CALL(env, napi_set_named_property(env, nInfo, "notificationType", nSlotType));
    return nInfo;
}

void JsEnterpriseAdminExtension::OnSmsReceived(const SmsReceiveInfo &smsInfo)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnSmsReceived");
    auto task = [smsInfo, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_value argv[] = { CreateSmsReceiveInfoObject(env, smsInfo) };
        CallObjectMethod("onSmsReceived", argv, JS_NAPI_ARGC_ONE);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnNetworkInterfaceStateChange(const std::string &interfaceName, int32_t state)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnNetworkInterfaceStateChange");
    auto task = [interfaceName, state, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_value argv[] = { AbilityRuntime::CreateJsValue(env, interfaceName),
            AbilityRuntime::CreateJsValue(env, state) };
        CallObjectMethod("onNetworkInterfaceStateChange", argv, JS_NAPI_ARGC_TWO);
    };
    handler_->PostTask(task);
}

void JsEnterpriseAdminExtension::OnUsbDeviceAdded(const UsbDeviceInfo &usbDeviceInfo)
{
    EDMLOGI("JsEnterpriseAdminExtension::OnUsbDeviceAdded");
    auto task = [usbDeviceInfo, this]() {
        auto env = jsRuntime_.GetNapiEnv();
        napi_value argv[] = { CreateUsbDeviceInfoObject(env, usbDeviceInfo) };
        CallObjectMethod("onUsbDeviceAdded", argv, JS_NAPI_ARGC_ONE);
    };
    handler_->PostTask(task);
}

napi_value JsEnterpriseAdminExtension::CreateExternalStorageDeviceInfoObject(napi_env env,
    const ExternalStorageDeviceInfo &deviceInfo)
{
    napi_value nDeviceInfo = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nDeviceInfo));

    napi_value nType = nullptr;
    NAPI_CALL(env, napi_create_int32(env, deviceInfo.type, &nType));
    NAPI_CALL(env, napi_set_named_property(env, nDeviceInfo, "type", nType));

    napi_value nDevicePath = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, deviceInfo.devicePath.c_str(), NAPI_AUTO_LENGTH, &nDevicePath));
    NAPI_CALL(env, napi_set_named_property(env, nDeviceInfo, "devicePath", nDevicePath));

    napi_value nVolumeId = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, deviceInfo.volumeId.c_str(), NAPI_AUTO_LENGTH, &nVolumeId));
    NAPI_CALL(env, napi_set_named_property(env, nDeviceInfo, "volumeId", nVolumeId));

    napi_value nMountStatus = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, deviceInfo.mountStatus, &nMountStatus));
    NAPI_CALL(env, napi_set_named_property(env, nDeviceInfo, "mountStatus", nMountStatus));

    if (deviceInfo.vendorId != -1) {
        napi_value nVendorId = nullptr;
        NAPI_CALL(env, napi_create_int32(env, deviceInfo.vendorId, &nVendorId));
        NAPI_CALL(env, napi_set_named_property(env, nDeviceInfo, "vendorId", nVendorId));
    }

    if (deviceInfo.productId != -1) {
        napi_value nProductId = nullptr;
        NAPI_CALL(env, napi_create_int32(env, deviceInfo.productId, &nProductId));
        NAPI_CALL(env, napi_set_named_property(env, nDeviceInfo, "productId", nProductId));
    }

    if (!deviceInfo.serial.empty()) {
        napi_value nSerial = nullptr;
        NAPI_CALL(env, napi_create_string_utf8(env, deviceInfo.serial.c_str(), NAPI_AUTO_LENGTH, &nSerial));
        NAPI_CALL(env, napi_set_named_property(env, nDeviceInfo, "serial", nSerial));
    }

    return nDeviceInfo;
}

napi_value JsEnterpriseAdminExtension::CreateSmsReceiveInfoObject(napi_env env,
    const SmsReceiveInfo &smsInfo)
{
    napi_value nSmsInfo = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nSmsInfo));

    napi_value nSlotId = nullptr;
    NAPI_CALL(env, napi_create_int32(env, smsInfo.slotId, &nSlotId));
    NAPI_CALL(env, napi_set_named_property(env, nSmsInfo, "slotId", nSlotId));

    napi_value nTelephoneNumber = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, smsInfo.telephoneNumber.c_str(), NAPI_AUTO_LENGTH,
        &nTelephoneNumber));
    NAPI_CALL(env, napi_set_named_property(env, nSmsInfo, "telephoneNumber", nTelephoneNumber));

    napi_value nCount = nullptr;
    NAPI_CALL(env, napi_create_int32(env, smsInfo.count, &nCount));
    NAPI_CALL(env, napi_set_named_property(env, nSmsInfo, "count", nCount));

    napi_value nContent = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, smsInfo.content.c_str(), NAPI_AUTO_LENGTH, &nContent));
    NAPI_CALL(env, napi_set_named_property(env, nSmsInfo, "content", nContent));

    return nSmsInfo;
}

napi_value JsEnterpriseAdminExtension::CreateUsbInterfaceInfoObject(napi_env env, const USBInterfaceInfo &iface)
{
    napi_value value = nullptr;
    NAPI_CALL(env, napi_create_object(env, &value));
    napi_value nId = nullptr;
    NAPI_CALL(env, napi_create_int32(env, iface.id, &nId));
    NAPI_CALL(env, napi_set_named_property(env, value, "id", nId));
    napi_value nProtocol = nullptr;
    NAPI_CALL(env, napi_create_int32(env, iface.protocol, &nProtocol));
    NAPI_CALL(env, napi_set_named_property(env, value, "protocol", nProtocol));
    napi_value nClazz = nullptr;
    NAPI_CALL(env, napi_create_int32(env, iface.clazz, &nClazz));
    NAPI_CALL(env, napi_set_named_property(env, value, "clazz", nClazz));
    napi_value nSubClass = nullptr;
    NAPI_CALL(env, napi_create_int32(env, iface.subClass, &nSubClass));
    NAPI_CALL(env, napi_set_named_property(env, value, "subClass", nSubClass));
    napi_value nName = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, iface.name.c_str(), NAPI_AUTO_LENGTH, &nName));
    NAPI_CALL(env, napi_set_named_property(env, value, "name", nName));
    napi_value nStates = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, iface.isMount, &nStates));
    NAPI_CALL(env, napi_set_named_property(env, value, "isMount", nStates));
    return value;
}

napi_value JsEnterpriseAdminExtension::CreateUsbConfigurationInfoObject(napi_env env,
    const USBConfigurationInfo &config)
{
    napi_value value = nullptr;
    NAPI_CALL(env, napi_create_object(env, &value));
    napi_value nId = nullptr;
    NAPI_CALL(env, napi_create_int32(env, config.id, &nId));
    NAPI_CALL(env, napi_set_named_property(env, value, "id", nId));
    napi_value nName = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, config.name.c_str(), NAPI_AUTO_LENGTH, &nName));
    NAPI_CALL(env, napi_set_named_property(env, value, "name", nName));
    napi_value nStates = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, config.isMount, &nStates));
    NAPI_CALL(env, napi_set_named_property(env, value, "isMount", nStates));
    napi_value jsIfaces = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, config.interfaces.size(), &jsIfaces));
    for (size_t i = 0; i < config.interfaces.size(); i++) {
        napi_value item = CreateUsbInterfaceInfoObject(env, config.interfaces[i]);
        NAPI_CALL(env, napi_set_element(env, jsIfaces, i, item));
    }
    NAPI_CALL(env, napi_set_named_property(env, value, "interfaces", jsIfaces));
    return value;
}

napi_value JsEnterpriseAdminExtension::CreateUsbDeviceInfoObject(napi_env env, const UsbDeviceInfo &usbDeviceInfo)
{
    napi_value value = nullptr;
    NAPI_CALL(env, napi_create_object(env, &value));
    auto setInt = [&](const char *key, int32_t v) {
        napi_value n = nullptr;
        napi_create_int32(env, v, &n);
        napi_set_named_property(env, value, key, n);
    };
    auto setStr = [&](const char *key, const std::string &v) {
        napi_value n = nullptr;
        napi_create_string_utf8(env, v.c_str(), NAPI_AUTO_LENGTH, &n);
        napi_set_named_property(env, value, key, n);
    };
    setInt("busNum", usbDeviceInfo.busNum);
    setInt("devAddress", usbDeviceInfo.devAddress);
    setStr("serial", usbDeviceInfo.serial);
    setStr("name", usbDeviceInfo.name);
    setStr("manufacturerName", usbDeviceInfo.manufacturerName);
    setStr("productName", usbDeviceInfo.productName);
    setStr("version", usbDeviceInfo.version);
    setInt("vendorId", usbDeviceInfo.vendorId);
    setInt("productId", usbDeviceInfo.productId);
    setInt("clazz", usbDeviceInfo.clazz);
    setInt("subClass", usbDeviceInfo.subClass);
    setInt("protocol", usbDeviceInfo.protocol);
    napi_value nStates = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, usbDeviceInfo.isMount, &nStates));
    NAPI_CALL(env, napi_set_named_property(env, value, "isMount", nStates));
    napi_value jsConfigs = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, usbDeviceInfo.configs.size(), &jsConfigs));
    for (size_t i = 0; i < usbDeviceInfo.configs.size(); i++) {
        napi_value item = CreateUsbConfigurationInfoObject(env, usbDeviceInfo.configs[i]);
        NAPI_CALL(env, napi_set_element(env, jsConfigs, i, item));
    }
    NAPI_CALL(env, napi_set_named_property(env, value, "configs", jsConfigs));
    return value;
}

napi_value JsEnterpriseAdminExtension::CreateUpdateInfoObject(napi_env env, const UpdateInfo &updateInfo)
{
    napi_value nSystemUpdateInfo = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nSystemUpdateInfo));

    napi_value nVersionName = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, updateInfo.version.c_str(), NAPI_AUTO_LENGTH, &nVersionName));
    NAPI_CALL(env, napi_set_named_property(env, nSystemUpdateInfo, "versionName", nVersionName));

    napi_value nFirstReceivedTime = nullptr;
    NAPI_CALL(env, napi_create_int64(env, updateInfo.firstReceivedTime, &nFirstReceivedTime));
    NAPI_CALL(env, napi_set_named_property(env, nSystemUpdateInfo, "firstReceivedTime", nFirstReceivedTime));

    napi_value nPackageType = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, updateInfo.packageType.c_str(), NAPI_AUTO_LENGTH, &nPackageType));
    NAPI_CALL(env, napi_set_named_property(env, nSystemUpdateInfo, "packageType", nPackageType));

    return nSystemUpdateInfo;
}

napi_value JsEnterpriseAdminExtension::CreateInstallationResultObject(napi_env env,
    const std::string &bundleName, int32_t status, const std::string &errMsg)
{
    napi_value nInstallationResult = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nInstallationResult));

    std::string message = bundleName + (status == 0 ? " installed successfully." : " installed failed.");
    if (status != 0 && !errMsg.empty()) {
        message = errMsg;
    }
    napi_value nMessage = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, message.c_str(), NAPI_AUTO_LENGTH, &nMessage));
    NAPI_CALL(env, napi_set_named_property(env, nInstallationResult, "message", nMessage));

    napi_value nResult = nullptr;
    NAPI_CALL(env, napi_create_int32(env, status, &nResult));
    NAPI_CALL(env, napi_set_named_property(env, nInstallationResult, "result", nResult));

    return nInstallationResult;
}

napi_value JsEnterpriseAdminExtension::CreateResultObject(napi_env env, int32_t success)
{
    napi_value nResult = nullptr;
    NAPI_CALL(env, napi_create_int32(env, success, &nResult));
    return nResult;
}

napi_value JsEnterpriseAdminExtension::CreatePolicyChangedEvent(napi_env env,
    const PolicyChangedEvent &policyChangedEvent)
{
    napi_value nPolicyChangedEvent = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nPolicyChangedEvent));

    napi_value nBundleName = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, policyChangedEvent.GetAdminName().c_str(), NAPI_AUTO_LENGTH,
        &nBundleName));
    NAPI_CALL(env, napi_set_named_property(env, nPolicyChangedEvent, "bundleName", nBundleName));

    napi_value nFunctionName = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, policyChangedEvent.GetInterfaceName().c_str(), NAPI_AUTO_LENGTH,
        &nFunctionName));
    NAPI_CALL(env, napi_set_named_property(env, nPolicyChangedEvent, "functionName", nFunctionName));

    napi_value nParameters = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, policyChangedEvent.GetParameters().c_str(), NAPI_AUTO_LENGTH,
        &nParameters));
    NAPI_CALL(env, napi_set_named_property(env, nPolicyChangedEvent, "parameters", nParameters));

    napi_value nTime = nullptr;
    NAPI_CALL(env, napi_create_int64(env, policyChangedEvent.GetTimestamp(), &nTime));
    NAPI_CALL(env, napi_set_named_property(env, nPolicyChangedEvent, "time", nTime));

    return nPolicyChangedEvent;
}

napi_value JsEnterpriseAdminExtension::CallObjectMethod(const char* name, napi_value* argv, size_t argc)
{
    EDMLOGI("JsEnterpriseAdminExtension::CallObjectMethod(%{public}s), begin", name);

    if (!jsObj_) {
        EDMLOGW("Not found EnterpriseAdminExtension.js");
        return nullptr;
    }

    AbilityRuntime::HandleScope handleScope(jsRuntime_);
    auto env = jsRuntime_.GetNapiEnv();

    napi_value value = jsObj_->GetNapiValue();
    if (value == nullptr) {
        EDMLOGE("Failed to get EnterpriseAdminExtension object");
        return nullptr;
    }
    napi_value method = nullptr;
    napi_get_named_property(env, value, name, &method);

    if (method == nullptr) {
        EDMLOGE("Failed to get '%{public}s' from EnterpriseAdminExtension object", name);
        return nullptr;
    }
    napi_valuetype valueType = napi_undefined;
    napi_typeof(env, method, &valueType);
    if (valueType != napi_function) {
        EDMLOGE("'%{public}s' is not function", name);
        return nullptr;
    }

    EDMLOGI("JsEnterpriseAdminExtension::CallFunction(%{public}s), success", name);
    napi_value result = nullptr;
    napi_status status = napi_call_function(env, value, method, argc, argv, &result);
    if (status != napi_ok) {
        EDMLOGE("Failed to call function");
    }
    return result;
}

void JsEnterpriseAdminExtension::GetSrcPath(std::string& srcPath)
{
    if (!Extension::abilityInfo_->srcEntrance.empty()) {
        srcPath.append(Extension::abilityInfo_->moduleName + "/");
        srcPath.append(Extension::abilityInfo_->srcEntrance);
        srcPath.erase(srcPath.rfind('.'));
        srcPath.append(".abc");
    }
}
} // namespace EDM
} // namespace OHOS
