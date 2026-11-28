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

#include "array_string_serializer.h"
#include "message_parcel.h"
#include "preserve_order_array_string_serializer.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::EDM;

namespace OHOS {
namespace EDM {
namespace TEST {
class PreserveOrderArrayStringSerializerTest : public testing::Test {};

/**
 * @tc.name: GetPolicy_PreserveOrder
 * @tc.desc: GetPolicy preserves the caller-provided order.
 * @tc.type: FUNC
 */
HWTEST_F(PreserveOrderArrayStringSerializerTest, GetPolicy_PreserveOrder, TestSize.Level1)
{
    auto serializer = PreserveOrderArrayStringSerializer::GetInstance();
    MessageParcel data;
    data.WriteStringVector({ "sound", "brightness", "combined_slider" });
    std::vector<std::string> result;
    ASSERT_TRUE(serializer->GetPolicy(data, result));
    const std::vector<std::string> expected = { "sound", "brightness", "combined_slider" };
    ASSERT_EQ(result, expected);
}

/**
 * @tc.name: GetPolicy_DeduplicatePreserveFirst
 * @tc.desc: Duplicate values keep their first occurrence and input order.
 * @tc.type: FUNC
 */
HWTEST_F(PreserveOrderArrayStringSerializerTest, GetPolicy_DeduplicatePreserveFirst, TestSize.Level1)
{
    auto serializer = PreserveOrderArrayStringSerializer::GetInstance();
    MessageParcel data;
    data.WriteStringVector({ "sound", "brightness", "sound", "combined_slider", "brightness" });
    std::vector<std::string> result;
    ASSERT_TRUE(serializer->GetPolicy(data, result));
    const std::vector<std::string> expected = { "sound", "brightness", "combined_slider" };
    ASSERT_EQ(result, expected);
}

/**
 * @tc.name: GetPolicy_Empty
 * @tc.desc: Empty input returns an empty result.
 * @tc.type: FUNC
 */
HWTEST_F(PreserveOrderArrayStringSerializerTest, GetPolicy_Empty, TestSize.Level1)
{
    auto serializer = PreserveOrderArrayStringSerializer::GetInstance();
    MessageParcel data;
    data.WriteStringVector({});
    std::vector<std::string> result = { "stale" };
    ASSERT_TRUE(serializer->GetPolicy(data, result));
    ASSERT_TRUE(result.empty());
}

/**
 * @tc.name: SerializeDeserialize_PreserveOrder
 * @tc.desc: Serialize/Deserialize round trip preserves order.
 * @tc.type: FUNC
 */
HWTEST_F(PreserveOrderArrayStringSerializerTest, SerializeDeserialize_PreserveOrder, TestSize.Level1)
{
    auto serializer = PreserveOrderArrayStringSerializer::GetInstance();
    const std::vector<std::string> input = { "sound", "brightness", "combined_slider" };
    std::string jsonString;
    ASSERT_TRUE(serializer->Serialize(input, jsonString));
    std::vector<std::string> output;
    ASSERT_TRUE(serializer->Deserialize(jsonString, output));
    ASSERT_EQ(output, input);
}

/**
 * @tc.name: WritePolicy_PreserveOrder
 * @tc.desc: WritePolicy preserves the order in the parcel.
 * @tc.type: FUNC
 */
HWTEST_F(PreserveOrderArrayStringSerializerTest, WritePolicy_PreserveOrder, TestSize.Level1)
{
    auto serializer = PreserveOrderArrayStringSerializer::GetInstance();
    std::vector<std::string> input = { "sound", "brightness", "combined_slider" };
    MessageParcel reply;
    ASSERT_TRUE(serializer->WritePolicy(reply, input));
    std::vector<std::string> output;
    ASSERT_TRUE(reply.ReadStringVector(&output));
    ASSERT_EQ(output, input);
}

/**
 * @tc.name: MergePolicy_PreserveOrderUnion
 * @tc.desc: MergePolicy keeps the first occurrence order across admin arrays.
 * @tc.type: FUNC
 */
HWTEST_F(PreserveOrderArrayStringSerializerTest, MergePolicy_PreserveOrderUnion, TestSize.Level1)
{
    auto serializer = PreserveOrderArrayStringSerializer::GetInstance();
    std::vector<std::vector<std::string>> input = {
        { "sound", "brightness" },
        { "brightness", "combined_slider" },
        { "focus_mode", "sound" }
    };
    std::vector<std::string> result;
    ASSERT_TRUE(serializer->MergePolicy(input, result));
    const std::vector<std::string> expected = { "sound", "brightness", "combined_slider", "focus_mode" };
    ASSERT_EQ(result, expected);
}

/**
 * @tc.name: ArrayStringSerializer_RemainSorted
 * @tc.desc: The existing ArrayStringSerializer keeps the sort-and-unique behavior.
 * @tc.type: FUNC
 */
HWTEST_F(PreserveOrderArrayStringSerializerTest, ArrayStringSerializer_RemainSorted, TestSize.Level1)
{
    auto serializer = ArrayStringSerializer::GetInstance();
    MessageParcel data;
    data.WriteStringVector({ "sound", "brightness", "combined_slider", "sound" });
    std::vector<std::string> result;
    ASSERT_TRUE(serializer->GetPolicy(data, result));
    const std::vector<std::string> expected = { "brightness", "combined_slider", "sound" };
    ASSERT_EQ(result, expected);
}
} // namespace TEST
} // namespace EDM
} // namespace OHOS
