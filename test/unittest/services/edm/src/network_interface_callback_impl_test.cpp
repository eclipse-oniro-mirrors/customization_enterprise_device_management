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

#define private public
#include "event_subscription_manager.h"
#include "network_interface_callback_impl.h"
#undef private

#include <gtest/gtest.h>

#include <atomic>
#include <memory>
#include <string>
#include <vector>

#include "edm_event_data.h"
#include "errors.h"
#include "managed_event.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
namespace {
constexpr uint32_t INTERFACE_STATE_CHANGE_CODE = static_cast<uint32_t>(ManagedEvent::INTERFACE_STATE_CHANGE);
constexpr int32_t LINK_UP_CODE = 0;
constexpr int32_t LINK_DOWN_CODE = 1;
constexpr uint32_t TEST_HANDLE_ID = 999001;
const char* const TEST_IF_NAME = "eth0";
} // namespace

class NetworkInterfaceCallbackImplTest : public testing::Test {
protected:
    void SetUp() override
    {
        alive_ = std::make_shared<std::atomic<bool>>(true);
        EventSubscriptionManager::SubscriptionEntry entry;
        entry.handleId = TEST_HANDLE_ID;
        entry.subscriberId = "ni_callback_test";
        entry.type = SubscriberType::SA_CORE;
        entry.eventId = EventId{INTERFACE_STATE_CHANGE_CODE};
        entry.callback = [this](const EdmEventData &data) { captured_.push_back(data); };
        manager_.subscriptions_[TEST_HANDLE_ID] = entry;
    }

    void TearDown() override
    {
        manager_.subscriptions_.erase(TEST_HANDLE_ID);
        captured_.clear();
    }

    EventSubscriptionManager manager_;
    std::shared_ptr<std::atomic<bool>> alive_;
    std::vector<EdmEventData> captured_;
};

/**
 * @tc.name: OnInterfaceLinkStateChanged_AliveNull_NoDispatch
 * @tc.desc: A null alive flag suppresses dispatch and returns ERR_OK.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceCallbackImplTest, OnInterfaceLinkStateChanged_AliveNull_NoDispatch, TestSize.Level1)
{
    NetworkInterfaceCallbackImpl callback(nullptr, manager_);
    EXPECT_EQ(callback.OnInterfaceLinkStateChanged(TEST_IF_NAME, true), ERR_OK);
    EXPECT_TRUE(captured_.empty());
}

/**
 * @tc.name: OnInterfaceLinkStateChanged_AliveFalse_NoDispatch
 * @tc.desc: A cleared alive flag suppresses dispatch after unsubscribe and returns ERR_OK.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceCallbackImplTest, OnInterfaceLinkStateChanged_AliveFalse_NoDispatch, TestSize.Level1)
{
    alive_->store(false);
    NetworkInterfaceCallbackImpl callback(alive_, manager_);
    EXPECT_EQ(callback.OnInterfaceLinkStateChanged(TEST_IF_NAME, true), ERR_OK);
    EXPECT_TRUE(captured_.empty());
}

/**
 * @tc.name: OnInterfaceLinkStateChanged_Up_DispatchesLinkUpEvent
 * @tc.desc: Link up dispatches INTERFACE_STATE_CHANGE with the interface name and code 0.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceCallbackImplTest, OnInterfaceLinkStateChanged_Up_DispatchesLinkUpEvent, TestSize.Level1)
{
    NetworkInterfaceCallbackImpl callback(alive_, manager_);
    EXPECT_EQ(callback.OnInterfaceLinkStateChanged(TEST_IF_NAME, true), ERR_OK);
    ASSERT_EQ(captured_.size(), 1u);
    EXPECT_EQ(captured_[0].eventId.code, INTERFACE_STATE_CHANGE_CODE);
    EXPECT_EQ(captured_[0].commonEventData.GetData(), TEST_IF_NAME);
    EXPECT_EQ(captured_[0].commonEventData.GetCode(), LINK_UP_CODE);
}

/**
 * @tc.name: OnInterfaceLinkStateChanged_Down_DispatchesLinkDownEvent
 * @tc.desc: Link down dispatches INTERFACE_STATE_CHANGE with the interface name and code 1.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceCallbackImplTest, OnInterfaceLinkStateChanged_Down_DispatchesLinkDownEvent, TestSize.Level1)
{
    NetworkInterfaceCallbackImpl callback(alive_, manager_);
    EXPECT_EQ(callback.OnInterfaceLinkStateChanged(TEST_IF_NAME, false), ERR_OK);
    ASSERT_EQ(captured_.size(), 1u);
    EXPECT_EQ(captured_[0].eventId.code, INTERFACE_STATE_CHANGE_CODE);
    EXPECT_EQ(captured_[0].commonEventData.GetData(), TEST_IF_NAME);
    EXPECT_EQ(captured_[0].commonEventData.GetCode(), LINK_DOWN_CODE);
}

/**
 * @tc.name: OnInterfaceLinkStateChanged_EmptyIfName_DispatchesEmptyData
 * @tc.desc: An empty interface name is forwarded as-is instead of being dropped.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceCallbackImplTest, OnInterfaceLinkStateChanged_EmptyIfName_DispatchesEmptyData, TestSize.Level1)
{
    NetworkInterfaceCallbackImpl callback(alive_, manager_);
    EXPECT_EQ(callback.OnInterfaceLinkStateChanged("", true), ERR_OK);
    ASSERT_EQ(captured_.size(), 1u);
    EXPECT_EQ(captured_[0].commonEventData.GetData(), "");
    EXPECT_EQ(captured_[0].commonEventData.GetCode(), LINK_UP_CODE);
}

/**
 * @tc.name: OnInterfaceLinkStateChanged_AliveRestored_Dispatches
 * @tc.desc: The alive flag is read on every call, so re-activating it resumes dispatch.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceCallbackImplTest, OnInterfaceLinkStateChanged_AliveRestored_Dispatches, TestSize.Level1)
{
    NetworkInterfaceCallbackImpl callback(alive_, manager_);
    alive_->store(false);
    EXPECT_EQ(callback.OnInterfaceLinkStateChanged(TEST_IF_NAME, true), ERR_OK);
    EXPECT_TRUE(captured_.empty());
    alive_->store(true);
    EXPECT_EQ(callback.OnInterfaceLinkStateChanged(TEST_IF_NAME, false), ERR_OK);
    ASSERT_EQ(captured_.size(), 1u);
    EXPECT_EQ(captured_[0].commonEventData.GetCode(), LINK_DOWN_CODE);
}

/**
 * @tc.name: DefaultCallbacks_ReturnOkWithoutDispatch
 * @tc.desc: The unhandled netsys callbacks return ERR_OK and never dispatch events.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceCallbackImplTest, DefaultCallbacks_ReturnOkWithoutDispatch, TestSize.Level1)
{
    NetworkInterfaceCallbackImpl callback(alive_, manager_);
    EXPECT_EQ(callback.OnInterfaceAddressUpdated(TEST_IF_NAME, "10.0.0.1", 24, 0), ERR_OK);
    EXPECT_EQ(callback.OnInterfaceAddressRemoved(TEST_IF_NAME, "10.0.0.1", 24, 0), ERR_OK);
    EXPECT_EQ(callback.OnInterfaceAdded(TEST_IF_NAME), ERR_OK);
    EXPECT_EQ(callback.OnInterfaceRemoved(TEST_IF_NAME), ERR_OK);
    EXPECT_EQ(callback.OnInterfaceChanged(TEST_IF_NAME, true), ERR_OK);
    EXPECT_EQ(callback.OnRouteChanged(true, TEST_IF_NAME, "0.0.0.0", "10.0.0.254"), ERR_OK);
    NetManagerStandard::NetsysControllerCallback::DhcpResult dhcpResult;
    EXPECT_EQ(callback.OnDhcpSuccess(dhcpResult), ERR_OK);
    EXPECT_EQ(callback.OnBandwidthReachedLimit("limit", TEST_IF_NAME), ERR_OK);
    EXPECT_TRUE(captured_.empty());
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
