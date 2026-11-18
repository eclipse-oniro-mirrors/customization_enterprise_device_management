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
   * Adds applications to the uninstallation blocklist. After being added, the applications in the blocklist cannot be
   * uninstalled. For example, an enterprise can add necessary enterprise applications to the uninstallation blocklist
   * to prevent them from being uninstalled by mistake, ensuring the security of enterprise device management.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - Names of the applications to be added to the blocklist.
   * @param { number } accountId - User account ID.
   *     <br>The value must be greater than or equal to 0.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function addDisallowedUninstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * Removes applications from the uninstallation blocklist. After being removed, the applications can be uninstalled
   * normally. For example, when an enterprise no longer needs to protect certain applications, it can remove them from
   * the blocklist to allow normal uninstallation.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - Names of the applications to be removed from the blocklist.
   * @param { number } accountId - User User account ID.
   *     The value must be greater than or equal to 0.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function removeDisallowedUninstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * Obtains applications in the uninstallation blocklist.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { number } accountId - User account ID.
   *     <br>The value must be greater than or equal to 0.
   * @param { common.QueryPolicy } [queryPolicy] - Query policy.
   * @returns { Array<string> } Names of the applications in the uninstallation blocklist.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function getDisallowedUninstallApps(accountId: number, queryPolicy?: common.QueryPolicy): Array<string>;

  /**
   * Adds applications to the installation allowlist. After being added, only applications in the allowlist can be
   * installed. For example, an enterprise can add only approved enterprise applications to the installation allowlist
   * to ensure that only authorized applications are installed on enterprise devices.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - Names of the applications to be added to the allowlist.
   * @param { number } accountId - User account ID.
   *     <br>The value must be greater than or equal to 0.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function addAllowedInstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * Removes applications from the installation allowlist. After being removed, the restriction on installing only
   * applications in the allowlist is removed. For example, when an enterprise no longer needs to restrict application
   * installation, it can remove applications from the allowlist.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { Array<string> } packageNames - Names of the applications to be removed from the allowlist.
   * @param { number } accountId - User account ID.
   *     <br>The value must be greater than or equal to 0.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function removeAllowedInstallApps(packageNames: Array<string>, accountId: number): void;

  /**
   * Obtains applications in the installation allowlist.
   *
   * @permission ohos.permission.ENTERPRISE_MANAGE_VIRTUAL
   * @param { number } accountId - User account ID.
   *     <br>The value must be greater than or equal to 0.
   * @param { common.QueryPolicy } [queryPolicy] - Query policy.
   * @returns { Array<string> } Names of the applications in the installation allowlist.
   * @throws { BusinessError } 201 - Permission verification failed. The application does not have the permission
   *     required to call the API.
   * @throws { BusinessError } 9200001 - The application is not an administrator application of the device.
   * @throws { BusinessError } 9200002 - The administrator application does not have permission to manage the device.
   * @throws { BusinessError } 9200012 - Parameter verification failed.
   * @throws { BusinessError } 9200016 - Service timeout.
   * @syscap SystemCapability.Customization.EnterpriseDeviceManager
   * @stagemodelonly
   * @since 26.1.0
   */
  function getAllowedInstallApps(accountId: number, queryPolicy?: common.QueryPolicy): Array<string>;
}

export default virtualManager;
