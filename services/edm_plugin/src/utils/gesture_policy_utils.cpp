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

#include "gesture_policy_utils.h"

#include "common_event_manager.h"
#include "common_event_support.h"
#include "edm_constants.h"
#include "edm_log.h"
#include "want.h"

namespace OHOS {
namespace EDM {
void GesturePolicyUtils::NotifyGesturePolicyChanged()
{
    EDMLOGD("GesturePolicyUtils NotifyGesturePolicyChanged.");
    AAFwk::Want want;
    want.SetAction(EdmConstants::GESTURE_POLICY_CHANGED_EVENT);
    want.SetBundle(EdmConstants::SCENEBOARD_BUNDLE_NAME);
    EventFwk::CommonEventData eventData;
    eventData.SetWant(want);
    if (!EventFwk::CommonEventManager::PublishCommonEvent(eventData)) {
        EDMLOGE("GesturePolicyUtils NotifyGesturePolicyChanged failed.");
    }
}
} // namespace EDM
} // namespace OHOS