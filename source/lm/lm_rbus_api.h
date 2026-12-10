/*
 * If not stated otherwise in this file or this component's Licenses.txt file the
 * following copyright and licenses apply:
 *
 * Copyright 2026 RDK Management
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
*/

/**********************************************************************
   Copyright [2026] [Cisco Systems, Inc.]
 
   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at
 
       http://www.apache.org/licenses/LICENSE-2.0
 
   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
**********************************************************************/

#ifndef  _LM_RBUS_API_H_
#define  _LM_RBUS_API_H_

#include <rbus/rbus.h>
#include <stdbool.h>

#define LMLITE_COMPONENT_NAME "lmlite"
bool checkRbusEnabled(void);
rbusError_t lmliteRbusInit(char const* pRbusComponentName);

#define LMLITE_MLO_RFC_PARAM "Device.DeviceInfo.X_RDKCENTRAL-COM_Report.NetworkDevicesStatus.MloRfcEnable"

/* WiFi-owned applied state of the repurposed 2.4GHz VAP (Device.WiFi.SSID.9 / AccessPoint.9) */
#define LMLITE_REPURPOSED_2G_VAP_STATUS "Device.WiFi.Repurposed2GVap.Status"
#define LMLITE_REPURPOSED_2G_VAP_SSID_INDEX 9
#define LMLITE_REPURPOSED_2G_VAP_SSID_STR "9"
/* Seconds rbus keeps retrying the Status subscription while OneWifi is not up */
#define LMLITE_REPURPOSED_2G_VAP_SUBSCRIBE_TIMEOUT 600
#define LMLITE_REPURPOSED_2G_VAP_REFRESH_SECS 5

/**
 * @brief Read the initial Repurposed2GVap.Status and subscribe to its changes
 */
void lm_initRepurposed2GVap(void);

/**
 * @brief Whether the repurposed 2.4GHz VAP (SSID.9) is currently serving as a private VAP
 */
bool lm_isRepurposed2GVapActive(void);

/**
 * @brief Same as lm_isRepurposed2GVapActive(), but while inactive re-reads Status (rate limited)
 *        to cover an event that arrives before the Status notification
 */
bool lm_isRepurposed2GVapActiveFresh(void);

/**
 * @brief Whether an SSID reference such as Device.WiFi.SSID.9 is the repurposed VAP
 */
bool lm_isRepurposedVapSsid(const char *ssid);

#ifdef LPM_MANAGER_SUPPORT
#define LMLITE_ACTIVE_WIFI_CLIENTS_EVENT "Device.X_RDKCENTRAL-COM_LM.ActiveWiFiClientsPresent"

/**
 * @brief Register the ActiveWiFiClientsPresent RBUS event element
 * @return 0 for success, -1 for failure
 */
int regActiveWifiClientsEvent(void);

/**
 * @brief Publish the ActiveWiFiClientsPresent RBUS event
 * @param[in] active   Current (new) active Wi-Fi client presence state
 * @param[in] previous Previous active Wi-Fi client presence state
 * @return RBUS_ERROR_SUCCESS on success (or no subscribers), rbusError_t otherwise
 */
rbusError_t publishActiveWifiClientsEvent(bool active, bool previous);

/**
 * @brief Check whether the ActiveWiFiClientsPresent event has subscribers
 * @return true if at least one subscriber is present, false otherwise
 */
bool hasActiveWifiClientsSubscribers(void);
#endif /* LPM_MANAGER_SUPPORT */

/**
 * @brief Get MLO RFC enable status
 * @return true if MLO lmLite is enabled, false otherwise
 */
bool get_lmLiteMLORfcEnable(void);

/**
 * @brief Set MLO RFC enable status and persist to PSM
 * @return 0 on success, 1 on failure
 */
int set_lmLiteMLORfcEnable(bool bValue);

/**
 * To persist TR181 parameter values in PSM DB.
 * @return status 0 for success or 1 for failure
 */
int rbus_StoreValueIntoPsmDB(char const* paramName, char const* value);

/**
 * To fetch TR181 parameter values from PSM DB.
 * @param[in] paramName   Fully qualified TR181 parameter name. Must not be NULL.
 * @param[out] paramValue Heap-allocated string containing the parameter value on
 *                        success. The caller is responsible for
 *                        freeing the returned pointer.
 * @return status 0 for success or 1 for failure
 */
int rbus_GetValueFromPsmDB(char const* paramName, char** paramValue);

/**
 * @brief Gets the rbus_handle for lmLite.
 *
 * @return rbusHandle_t value
 */
rbusHandle_t get_rbus_handle(void);

/**
 * @brief Initialize and register MLO RFC RBUS data elements
 * @return 0 for success, -1 for failure
 */
int regLMLiteDataModel(void);

/**
 * @brief Get the string value of an RBUS parameter.
 *
 * @param[in] param  Fully qualified TR181 parameter name. Must not be NULL.
 * @return           Heap-allocated string containing the parameter value on
 *                   success, or NULL on failure. The caller is responsible for
 *                   freeing the returned pointer.
 */
char* GetRbusString(char const* param);
#endif
