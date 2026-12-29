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
#include "network_interface_event_adapter.h"
#undef private

#include <gtest/gtest.h>

#include <atomic>
#include <memory>

#include "event_subscription_manager.h"
#include "i_event_source_adapter.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
class NetworkInterfaceEventAdapterTest : public testing::Test {
protected:
    void SetUp() override
    {
        manager_ = &EventSubscriptionManager::GetInstance();
    }

    EventSubscriptionManager *manager_;
};

/**
 * @tc.name: Constructor_InitializesCallbackAndAlive
 * @tc.desc: Constructor creates the netsys callback and an alive flag set to true, not yet registered.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceEventAdapterTest, Constructor_InitializesCallbackAndAlive, TestSize.Level1)
{
    NetworkInterfaceEventAdapter adapter(*manager_);
    EXPECT_NE(adapter.callback_, nullptr);
    ASSERT_NE(adapter.alive_, nullptr);
    EXPECT_TRUE(adapter.alive_->load());
    EXPECT_FALSE(adapter.registered_);
    EXPECT_EQ(adapter.GetAdapterType(), AdapterType::NETWORK_INTERFACE);
}

/**
 * @tc.name: SubscribeEvent_NullCallback_ReturnsFalse
 * @tc.desc: SubscribeEvent refuses to register when the callback is null and stays unregistered.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceEventAdapterTest, SubscribeEvent_NullCallback_ReturnsFalse, TestSize.Level1)
{
    NetworkInterfaceEventAdapter adapter(*manager_);
    adapter.callback_ = nullptr;
    EXPECT_FALSE(adapter.SubscribeEvent());
    EXPECT_FALSE(adapter.registered_);
}

/**
 * @tc.name: SubscribeEvent_AlreadyRegistered_ReturnsTrueWithoutRefresh
 * @tc.desc: A second SubscribeEvent returns early without touching the alive flag or re-registering.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceEventAdapterTest, SubscribeEvent_AlreadyRegistered_ReturnsTrueWithoutRefresh, TestSize.Level1)
{
    NetworkInterfaceEventAdapter adapter(*manager_);
    adapter.registered_ = true;
    adapter.alive_->store(false);
    EXPECT_TRUE(adapter.SubscribeEvent());
    EXPECT_FALSE(adapter.alive_->load());
    EXPECT_TRUE(adapter.registered_);
}

/**
 * @tc.name: UnsubscribeEvent_StopsDispatchAndResetsRegistered
 * @tc.desc: UnsubscribeEvent clears the alive flag so the callback stops dispatching, and resets registered.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceEventAdapterTest, UnsubscribeEvent_StopsDispatchAndResetsRegistered, TestSize.Level1)
{
    NetworkInterfaceEventAdapter adapter(*manager_);
    adapter.registered_ = true;
    EXPECT_TRUE(adapter.UnsubscribeEvent());
    ASSERT_NE(adapter.alive_, nullptr);
    EXPECT_FALSE(adapter.alive_->load());
    EXPECT_FALSE(adapter.registered_);
}

/**
 * @tc.name: Destructor_InvalidatesAliveFlag
 * @tc.desc: Destroying the adapter flips the shared alive flag to false so a retained callback is inert.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceEventAdapterTest, Destructor_InvalidatesAliveFlag, TestSize.Level1)
{
    std::shared_ptr<std::atomic<bool>> alive;
    {
        NetworkInterfaceEventAdapter adapter(*manager_);
        alive = adapter.alive_;
        ASSERT_NE(alive, nullptr);
        EXPECT_TRUE(alive->load());
    }
    EXPECT_FALSE(alive->load());
}

/**
 * @tc.name: SubscribeEvent_NetsysRegistration_SucceedsAndUnsubscribeRollsBack
 * @tc.desc: Real netsys registration succeeds on standard system and unsubscribe rolls the state back.
 * @tc.type: FUNC
 */
HWTEST_F(NetworkInterfaceEventAdapterTest,
    SubscribeEvent_NetsysRegistration_SucceedsAndUnsubscribeRollsBack, TestSize.Level1)
{
    NetworkInterfaceEventAdapter adapter(*manager_);
    ASSERT_TRUE(adapter.SubscribeEvent());
    EXPECT_TRUE(adapter.registered_);
    EXPECT_TRUE(adapter.alive_->load());
    EXPECT_TRUE(adapter.UnsubscribeEvent());
    EXPECT_FALSE(adapter.alive_->load());
    EXPECT_FALSE(adapter.registered_);
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
