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

import common from './@ohos.enterprise.common';

declare namespace virtualManager {
  /**
   * 将应用加入卓易通卸载黑名单，名单为包名字符串数组，增量合并去重。加入黑名单后，名单内的应用将无法被卸载。
   * 例如，企业可以将必要的应用加入卸载黑名单，防止其在卓易通内被误卸载，保障企业设备管理安全。
   * 名单持久化存储，卓易通侧拉取后阻止名单内应用卸载。
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - 待加入黑名单的应用名称。
   * @param { number } accountId - 用户账号 ID。
   *     <br>取值必须大于或等于 0。
   * @throws { BusinessError } 201 - 权限校验失败，应用没有调用该接口所需的权限。
   * @throws { BusinessError } 9200001 - 应用不是设备的管理员应用。
   * @throws { BusinessError } 9200002 - 设备管理员应用没有管理设备的权限。
   * @throws { BusinessError } 9200012 - 参数校验失败。
   * @throws { BusinessError } 9200016 - 服务超时。
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function addDisallowedUninstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * 将应用移出卓易通卸载黑名单（差集删减，幂等）。移出后，这些应用即可正常卸载。
   * 例如，当企业不再需要保护某些应用时，可将其从黑名单中移除，以允许在卓易通内正常卸载。
   * 名单持久化更新，移除不存在的包名不会报错。
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - 待移出黑名单的应用名称。
   * @param { number } accountId - 用户账号 ID。
   *     取值必须大于或等于 0。
   * @throws { BusinessError } 201 - 权限校验失败，应用没有调用该接口所需的权限。
   * @throws { BusinessError } 9200001 - 应用不是设备的管理员应用。
   * @throws { BusinessError } 9200002 - 设备管理员应用没有管理设备的权限。
   * @throws { BusinessError } 9200012 - 参数校验失败。
   * @throws { BusinessError } 9200016 - 服务超时。
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function removeDisallowedUninstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * 查询卓易通卸载黑名单中的应用。例如，MDM 应用可展示当前黑名单，卓易通侧可拉取全量合并名单进行卸载拦截。
   * 返回包名数组（集合语义，顺序不保证与设置顺序一致）；名单为空时返回空数组。
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { number } accountId - 用户账号 ID。
   *     <br>取值必须大于或等于 0。
   * @param { common.QueryPolicy } [queryPolicy] - 查询策略。
   * @returns { Array<string> } 卸载黑名单中的应用名称。
   * @throws { BusinessError } 201 - 权限校验失败，应用没有调用该接口所需的权限。
   * @throws { BusinessError } 9200001 - 应用不是设备的管理员应用。
   * @throws { BusinessError } 9200002 - 设备管理员应用没有管理设备的权限。
   * @throws { BusinessError } 9200012 - 参数校验失败。
   * @throws { BusinessError } 9200016 - 服务超时。
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function getDisallowedUninstallApps(accountId: number, queryPolicy?: common.QueryPolicy): Array<string>;

  /**
   * 将应用加入卓易通安装白名单，增量合并去重。加入后，仅白名单内的应用可以安装。
   * 例如，企业可仅将审批通过的应用加入安装白名单，确保企业设备上仅安装授权应用。
   * 名单持久化存储，卓易通侧拉取后仅放行名单内应用安装。
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - 待加入白名单的应用名称。
   * @param { number } accountId - 用户账号 ID。
   *     <br>取值必须大于或等于 0。
   * @throws { BusinessError } 201 - 权限校验失败，应用没有调用该接口所需的权限。
   * @throws { BusinessError } 9200001 - 应用不是设备的管理员应用。
   * @throws { BusinessError } 9200002 - 设备管理员应用没有管理设备的权限。
   * @throws { BusinessError } 9200012 - 参数校验失败。
   * @throws { BusinessError } 9200016 - 服务超时。
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function addAllowedInstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * 将应用移出卓易通安装白名单（差集删减，幂等）。移出后，仅允许安装白名单内应用的限制即被解除。
   * 例如，当企业不再需要限制某些应用安装时，可将其从白名单中移除。名单持久化更新。
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - 待移出白名单的应用名称。
   * @param { number } accountId - 用户账号 ID。
   *     <br>取值必须大于或等于 0。
   * @throws { BusinessError } 201 - 权限校验失败，应用没有调用该接口所需的权限。
   * @throws { BusinessError } 9200001 - 应用不是设备的管理员应用。
   * @throws { BusinessError } 9200002 - 设备管理员应用没有管理设备的权限。
   * @throws { BusinessError } 9200012 - 参数校验失败。
   * @throws { BusinessError } 9200016 - 服务超时。
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function removeAllowedInstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * 查询卓易通安装白名单中的应用。例如，MDM 应用可展示白名单，卓易通侧可拉取全量合并名单进行安装放行判定。
   * 返回包名数组（集合语义，顺序不保证与设置顺序一致）；名单为空时返回空数组。
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { number } accountId - 用户账号 ID。
   *     <br>取值必须大于或等于 0。
   * @param { common.QueryPolicy } [queryPolicy] - 查询策略。
   * @returns { Array<string> } 安装白名单中的应用名称。
   * @throws { BusinessError } 201 - 权限校验失败，应用没有调用该接口所需的权限。
   * @throws { BusinessError } 9200001 - 应用不是设备的管理员应用。
   * @throws { BusinessError } 9200002 - 设备管理员应用没有管理设备的权限。
   * @throws { BusinessError } 9200012 - 参数校验失败。
   * @throws { BusinessError } 9200016 - 服务超时。
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function getAllowedInstallApps(accountId: number, queryPolicy?: common.QueryPolicy): Array<string>;
}

export default virtualManager;
