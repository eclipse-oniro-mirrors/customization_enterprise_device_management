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

#include <gtest/gtest.h>

#include <memory>

#include "edm_form_manager_impl.h"
#include "utils.h"

using namespace testing::ext;

namespace OHOS {
namespace EDM {
namespace TEST {
class EdmFormManagerImplTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override
    {
        TEST::Utils::SetEdmInitialEnv();
    }
    void TearDown() override
    {
        TEST::Utils::ResetTokenTypeAndUid();
        ASSERT_TRUE(TEST::Utils::IsOriginalUTEnv());
    }
};

/**
 * @tc.name: GetInstance_ReturnsNonNullSingleton
 * @tc.desc: GetInstance creates the form manager singleton on first use.
 * @tc.type: FUNC
 */
HWTEST_F(EdmFormManagerImplTest, GetInstance_ReturnsNonNullSingleton, TestSize.Level1)
{
    auto instance = EdmFormManagerImpl::GetInstance();
    EXPECT_NE(instance, nullptr);
}

/**
 * @tc.name: GetInstance_ReturnsSameInstance
 * @tc.desc: Repeated GetInstance calls return the same singleton object.
 * @tc.type: FUNC
 */
HWTEST_F(EdmFormManagerImplTest, GetInstance_ReturnsSameInstance, TestSize.Level1)
{
    auto first = EdmFormManagerImpl::GetInstance();
    auto second = EdmFormManagerImpl::GetInstance();
    ASSERT_NE(first, nullptr);
    EXPECT_EQ(first.get(), second.get());
}

/**
 * @tc.name: GetInstance_WiresInterfaceInstance
 * @tc.desc: GetInstance publishes the singleton through the IEdmFormManager interface pointer.
 * @tc.type: FUNC
 */
HWTEST_F(EdmFormManagerImplTest, GetInstance_WiresInterfaceInstance, TestSize.Level1)
{
    auto instance = EdmFormManagerImpl::GetInstance();
    ASSERT_NE(instance, nullptr);
    EXPECT_EQ(IEdmFormManager::iInstance_, instance.get());
    EXPECT_EQ(IEdmFormManager::GetInstance(), instance.get());
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
