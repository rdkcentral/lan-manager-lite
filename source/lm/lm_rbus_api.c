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
#include "lm_rbus_api.h"
#include "ccsp_lmliteLog_wrapper.h"
#include "ansc_platform.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdbool.h>
#include <time.h>

static rbusHandle_t rbus_handle;

#ifdef LPM_MANAGER_SUPPORT
#define WIFI_CLIENTS_DATA_ELEM_COUNT  sizeof(dataElements)/sizeof(dataElements[0])

/* Provided by lm_main.c: returns current active Wi-Fi client presence state */
extern bool lm_get_active_wifi_clients_present(void);

/* Tracks active subscribers for the ActiveWiFiClientsPresent event */
static int g_activeWifiClientsSubscribers = 0;
static pthread_mutex_t g_activeWifiClientsSubMutex = PTHREAD_MUTEX_INITIALIZER;
#endif

pthread_mutex_t g_mloRfcMutex = PTHREAD_MUTEX_INITIALIZER;

/* Global variable for MLO RFC enable status */
static bool g_MLORfcEnabled = false;

//Initiate Rbus
rbusError_t lmliteRbusInit(char const* pRbusComponentName)
{
    rbusError_t ret = RBUS_ERROR_SUCCESS;
    CcspTraceInfo(("rbus_open for component %s\n", pRbusComponentName));
    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, rbus_open for component %s\n", pRbusComponentName));
    ret = rbus_open(&rbus_handle, pRbusComponentName);
    if(ret != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError(("LMLiteRbusInit failed with error code %d\n", ret));
        return ret;
    }
    CcspTraceInfo(("LMLiteRbusInit is success. ret is %d\n", ret));
    return ret;
}

//Checking the Rbus active status
bool checkRbusEnabled(void)
{
    bool isRbus = false;
    if(RBUS_ENABLED == rbus_checkStatus())
    {
        isRbus = true;
    }
    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, LMLite RBUS mode active status = %s\n", isRbus ? "true":"false"));
    return isRbus;
}

rbusHandle_t get_rbus_handle(void)
{
    return rbus_handle;
}

/**
 * To persist TR181 parameter values in PSM DB.
 */
int rbus_StoreValueIntoPsmDB(char const* paramName, char const* value)
{
    rbusObject_t inParams;
    rbusObject_t outParams;
    rbusValue_t setvalue;
    rbusError_t rc = RBUS_ERROR_SUCCESS;

    if(!rbus_handle)
    {
        CcspTraceError(("%s: failed as rbus_handle is empty\n", __FUNCTION__));
        return 1;
    }

    rbusObject_Init(&inParams, NULL);
    rbusValue_Init(&setvalue);
    rbusValue_SetString(setvalue, value);
    rbusObject_SetValue(inParams, paramName, setvalue);
    rbusValue_Release(setvalue);

    rc = rbusMethod_Invoke(rbus_handle, "SetPSMRecordValue()", inParams, &outParams);
    rbusObject_Release(inParams);
    if(rc != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError(("%s: SetPSMRecordValue failed with err %d: %s\n", __FUNCTION__, rc, rbusError_ToString(rc)));
    }
    else
    {
        CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: SetPSMRecordValue is success\n", __FUNCTION__));
        rbusObject_Release(outParams);
        return 0;
    }
    return 1;
}

/**
 * To fetch TR181 parameter values from PSM DB.
 */
int rbus_GetValueFromPsmDB(char const* paramName, char** paramValue)
{
    rbusObject_t inParams;
    rbusObject_t outParams;
    rbusValue_t setvalue;
    rbusError_t rc = RBUS_ERROR_SUCCESS;

    if(!rbus_handle)
    {
        CcspTraceError(("%s: failed as rbus_handle is empty\n", __FUNCTION__));
        return 1;
    }

    rbusObject_Init(&inParams, NULL);
    rbusValue_Init(&setvalue);
    rbusValue_SetString(setvalue, "value");
    rbusObject_SetValue(inParams, paramName, setvalue);
    rbusValue_Release(setvalue);

    rc = rbusMethod_Invoke(rbus_handle, "GetPSMRecordValue()", inParams, &outParams);
    rbusObject_Release(inParams);
    if(rc != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError(("%s: GetPSMRecordValue failed with err %d: %s\n", __FUNCTION__, rc, rbusError_ToString(rc)));
    }
    else
    {
        CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: GetPSMRecordValue is success\n", __FUNCTION__));
        rbusProperty_t prop = NULL;
        rbusValue_t value = NULL;
        char *str_value = NULL;
        prop = rbusObject_GetProperties(outParams);
        while(prop)
        {
            value = rbusProperty_GetValue(prop);
            if(value)
            {
                /* Free previous str_value before overwriting to avoid resource leak*/
                if(str_value)
                {
                    free(str_value);
                }
                str_value = rbusValue_ToString(value,NULL,0);
                if(str_value)
                {
                    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: Parameter Name : %s\n", __FUNCTION__, rbusProperty_GetName(prop)));
                    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: Parameter Value fetched: %s\n", __FUNCTION__, str_value));
                }
            }
            prop = rbusProperty_GetNext(prop);
        }
        if(str_value != NULL)
        {
            *paramValue = strdup(str_value);
            free(str_value);
            str_value = NULL;
            if(*paramValue == NULL)
            {
                CcspTraceError(("%s: strdup failed for parameter value\n", __FUNCTION__));
                rbusObject_Release(outParams);
                return 1;
            }
            CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: Requested param DB value [%s]\n", __FUNCTION__, *paramValue));
            rbusObject_Release(outParams);
            return 0;
        }
        /* No property value found: release outParams to avoid resource leak*/
        rbusObject_Release(outParams);
    }
    return 1;
}

/**
 * @brief Set MLO RFC enable status and persist to PSM
 */
int set_lmLiteMLORfcEnable(bool bValue)
{
    // Update PSM DB Value
    int retPsmSet = 0;
    char *buf = NULL;

    buf = bValue ? "true" : "false";

    retPsmSet = rbus_StoreValueIntoPsmDB(LMLITE_MLO_RFC_PARAM, buf);
    if (retPsmSet != 0)
    {
        CcspTraceError((" %s: PSM set failed ret %d for parameter %s and value %s\n", __FUNCTION__, retPsmSet, LMLITE_MLO_RFC_PARAM, buf));
        return 1;
    }
    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: PSM set success for parameter %s and value %s\n", __FUNCTION__, LMLITE_MLO_RFC_PARAM, buf));

    /* Update global MLO RFC variable under mutex to avoid data races */
    pthread_mutex_lock(&g_mloRfcMutex);
    g_MLORfcEnabled = bValue;
    pthread_mutex_unlock(&g_mloRfcMutex);
    if(bValue == true)
    {
        CcspTraceInfo(("lmLite MLO RFC is enabled\n"));
    }
    else
    {
        CcspTraceInfo(("lmLite MLO RFC is disabled\n"));
    }
    return 0;
}

/* Provided by lm_main.c: marks hosts on the repurposed VAP offline when it stops being private */
extern void Hosts_RepurposedVapDisabled(void);

static pthread_mutex_t g_repurposedVapMutex = PTHREAD_MUTEX_INITIALIZER;
static bool g_repurposed2GVapActive = false;

bool lm_isRepurposed2GVapActive(void)
{
    bool active;
    pthread_mutex_lock(&g_repurposedVapMutex);
    active = g_repurposed2GVapActive;
    pthread_mutex_unlock(&g_repurposedVapMutex);
    return active;
}

static bool repurposedVapValueToBool(rbusValue_t value)
{
    if (value == NULL)
    {
        return false;
    }
    if (rbusValue_GetType(value) == RBUS_BOOLEAN)
    {
        return rbusValue_GetBoolean(value);
    }
    char *str = rbusValue_ToString(value, NULL, 0);
    bool result = (str != NULL) && (strcasecmp(str, "true") == 0 || strcmp(str, "1") == 0);
    free(str);
    return result;
}

static void lm_setRepurposed2GVapActive(bool active)
{
    bool previous;
    pthread_mutex_lock(&g_repurposedVapMutex);
    previous = g_repurposed2GVapActive;
    g_repurposed2GVapActive = active;
    pthread_mutex_unlock(&g_repurposedVapMutex);

    CcspTraceInfo(("%s: Repurposed2GVap active state %d -> %d\n", __FUNCTION__, previous, active));
    if (previous && !active)
    {
        Hosts_RepurposedVapDisabled();
    }
}

bool lm_isRepurposedVapSsid(const char *ssid)
{
    const char *index = (ssid != NULL) ? strrchr(ssid, '.') : NULL;
    return (index != NULL) && (strcmp(index + 1, LMLITE_REPURPOSED_2G_VAP_SSID_STR) == 0);
}

bool lm_isRepurposed2GVapActiveFresh(void)
{
    static time_t lastRefresh = 0;
    static pthread_mutex_t refreshMutex = PTHREAD_MUTEX_INITIALIZER;
    rbusValue_t value = NULL;
    time_t now;
    bool refresh;

    if (lm_isRepurposed2GVapActive())
    {
        return true;
    }

    /* The Status event can arrive after the first SSID.9 association, so re-read it,
     * rate limited because every SSID.9 event reaches here while the feature is off */
    now = time(NULL);
    pthread_mutex_lock(&refreshMutex);
    refresh = (rbus_handle != NULL) && (now - lastRefresh >= LMLITE_REPURPOSED_2G_VAP_REFRESH_SECS);
    if (refresh)
    {
        lastRefresh = now;
    }
    pthread_mutex_unlock(&refreshMutex);

    if (refresh && rbus_get(rbus_handle, LMLITE_REPURPOSED_2G_VAP_STATUS, &value) == RBUS_ERROR_SUCCESS)
    {
        lm_setRepurposed2GVapActive(repurposedVapValueToBool(value));
        rbusValue_Release(value);
    }
    return lm_isRepurposed2GVapActive();
}

static void repurposed2GVapEventHandler(rbusHandle_t handle, rbusEvent_t const *event, rbusEventSubscription_t *subscription)
{
    (void)subscription;
    rbusValue_t value = NULL;

    /* OneWifi publishes this event with its own payload, so the "value" key is not guaranteed */
    if (event != NULL && event->data != NULL)
    {
        value = rbusObject_GetValue(event->data, "value");
        if (value != NULL)
        {
            lm_setRepurposed2GVapActive(repurposedVapValueToBool(value));
            return;
        }
    }

    /* No usable payload: read the current applied state instead */
    rbusValue_t current = NULL;
    rbusError_t rc = rbus_get(handle, LMLITE_REPURPOSED_2G_VAP_STATUS, &current);
    if (rc != RBUS_ERROR_SUCCESS)
    {
        CcspTraceWarning(("%s: no value in %s event and rbus_get failed: %d - %s\n", __FUNCTION__,
                          LMLITE_REPURPOSED_2G_VAP_STATUS, rc, rbusError_ToString(rc)));
        return;
    }
    lm_setRepurposed2GVapActive(repurposedVapValueToBool(current));
    rbusValue_Release(current);
}

static void repurposed2GVapSubscribeHandler(rbusHandle_t handle, rbusEventSubscription_t *subscription, rbusError_t error)
{
    rbusValue_t value = NULL;
    rbusError_t rc;

    (void)subscription;
    if (error != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError(("%s: subscribe %s failed: %d - %s\n", __FUNCTION__,
                        LMLITE_REPURPOSED_2G_VAP_STATUS, error, rbusError_ToString(error)));
        return;
    }
    CcspTraceInfo(("%s: subscribed to %s\n", __FUNCTION__, LMLITE_REPURPOSED_2G_VAP_STATUS));

    /* Read only after subscribing, so a change between the read and the subscription is not lost */
    rc = rbus_get(handle, LMLITE_REPURPOSED_2G_VAP_STATUS, &value);
    if (rc == RBUS_ERROR_SUCCESS)
    {
        lm_setRepurposed2GVapActive(repurposedVapValueToBool(value));
        rbusValue_Release(value);
    }
    else
    {
        CcspTraceWarning(("%s: rbus_get %s failed: %d - %s\n", __FUNCTION__,
                          LMLITE_REPURPOSED_2G_VAP_STATUS, rc, rbusError_ToString(rc)));
    }
}

void lm_initRepurposed2GVap(void)
{
    rbusError_t rc;

    if (rbus_handle == NULL)
    {
        CcspTraceError(("%s: rbus_handle is empty\n", __FUNCTION__));
        return;
    }

    /* OneWifi may not have registered the provider yet: rbus retries in the background
     * (without blocking LMLite init) and reports the outcome to the subscribe handler */
    rc = rbusEvent_SubscribeAsync(rbus_handle, LMLITE_REPURPOSED_2G_VAP_STATUS, repurposed2GVapEventHandler,
                                  repurposed2GVapSubscribeHandler, NULL, LMLITE_REPURPOSED_2G_VAP_SUBSCRIBE_TIMEOUT);
    if (rc != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError(("%s: rbusEvent_SubscribeAsync %s failed: %d - %s\n", __FUNCTION__,
                        LMLITE_REPURPOSED_2G_VAP_STATUS, rc, rbusError_ToString(rc)));
    }
}

/**
 * @brief Get MLO RFC enable status
 */
bool get_lmLiteMLORfcEnable(void)
{
    bool isRfc = false;
    pthread_mutex_lock(&g_mloRfcMutex);
    isRfc = g_MLORfcEnabled;
    pthread_mutex_unlock(&g_mloRfcMutex);
    return isRfc;
}

/**
 * @brief RBUS Set handler for MLO RFC parameter
 */
static rbusError_t lmLiteMLO_RfcSetHandler(rbusHandle_t handle, rbusProperty_t prop, rbusSetHandlerOptions_t* opts)
{
    (void)handle;
    (void)opts;
    const char *propertyName;
    propertyName = rbusProperty_GetName(prop);
    if (propertyName == NULL)
    {
        CcspTraceError(("%s: Unable to handle set request for property\n", __FUNCTION__));
        return RBUS_ERROR_INVALID_INPUT;
    }

    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: Property Name is %s\n", __FUNCTION__, propertyName));

    if (strcmp(propertyName, LMLITE_MLO_RFC_PARAM) != 0)
    {
        CcspTraceError(("%s: Unexpected parameter %s\n", __FUNCTION__, propertyName));
        return RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
    }
    
    rbusValue_t paramValue_t = NULL;
    rbusValueType_t type;

    paramValue_t = rbusProperty_GetValue(prop);
    if (paramValue_t == NULL)
    {
        CcspTraceError(("%s: value is NULL\n", __FUNCTION__));
        return RBUS_ERROR_INVALID_INPUT;
    }

    type = rbusValue_GetType(paramValue_t);
    if (type != RBUS_BOOLEAN)
    {
        CcspTraceError(("%s: Unexpected value type %d\n", __FUNCTION__, type));
        return RBUS_ERROR_INVALID_INPUT;
    }

    bool paramVal = rbusValue_GetBoolean(paramValue_t);
    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: Setting MLO RFC to %s\n", __FUNCTION__, paramVal ? "true" : "false"));

    if (set_lmLiteMLORfcEnable(paramVal) != 0) {
        CcspTraceError(("%s: set_lmLiteMLORfcEnable failed\n", __FUNCTION__));
        return RBUS_ERROR_BUS_ERROR;
    }

    CcspTraceInfo(("MLO RFC set successfully to %s\n", paramVal ? "true" : "false"));
    return RBUS_ERROR_SUCCESS;
}

/**
 * @brief RBUS Get handler for MLO RFC parameter
 */
static rbusError_t lmLiteMLO_RfcGetHandler(rbusHandle_t handle, rbusProperty_t property, rbusGetHandlerOptions_t* opts)
{
    (void)handle;
    (void)opts;

    const char *propertyName;
    propertyName = rbusProperty_GetName(property);
    if (propertyName == NULL)
    {
        CcspTraceError(("%s: Unable to handle get request for property\n", __FUNCTION__));
        return RBUS_ERROR_INVALID_INPUT;
    }

    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: Property Name is %s\n", __FUNCTION__, propertyName));

    if (strcmp(propertyName, LMLITE_MLO_RFC_PARAM) != 0)
    {
        CcspTraceError(("%s: Unexpected parameter %s\n", __FUNCTION__, propertyName));
        return RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
    }

    int retPsmGet = 0;
    rbusValue_t value;
    bool mloRfcEnabled = false;

    char *tmpchar = NULL;

    /* Get value from PSM DB */
    retPsmGet = rbus_GetValueFromPsmDB(LMLITE_MLO_RFC_PARAM, &tmpchar);
    if (retPsmGet == 0)
    {
      if (tmpchar != NULL)
      {
          if ((strcmp(tmpchar, "true") == 0) || (strcmp(tmpchar, "TRUE") == 0))
          {
            pthread_mutex_lock(&g_mloRfcMutex);
            g_MLORfcEnabled = true;
            pthread_mutex_unlock(&g_mloRfcMutex);
          }
          else
          {
            pthread_mutex_lock(&g_mloRfcMutex);
            g_MLORfcEnabled = false;
            pthread_mutex_unlock(&g_mloRfcMutex);
          }
          CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: MLO RFC value from PSM = %s\n", __FUNCTION__, tmpchar));
          free(tmpchar);
      }
    }
    else
    {
        if (tmpchar)
            free(tmpchar);
        pthread_mutex_lock(&g_mloRfcMutex);
        CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: PSM get failed ret %d, using cached value %d\n",__FUNCTION__, retPsmGet, g_MLORfcEnabled));
        pthread_mutex_unlock(&g_mloRfcMutex);
    }

    /* Use cached in-memory value; PSM is read at init and on set */
    pthread_mutex_lock(&g_mloRfcMutex);
    mloRfcEnabled = g_MLORfcEnabled;
    pthread_mutex_unlock(&g_mloRfcMutex);

    rbusValue_Init(&value);
    rbusValue_SetBoolean(value, mloRfcEnabled);
    rbusProperty_SetValue(property, value);
    rbusValue_Release(value);

    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, %s: Mlo Rfc value fetched is %s\n", __FUNCTION__, mloRfcEnabled ? "true" : "false"));
    return RBUS_ERROR_SUCCESS;
}

/**
 * @brief Initialize and register MLO RFC RBUS data elements
 * @return 0 for success, -1 for failure
 */
int regLMLiteDataModel(void)
{
    rbusError_t ret = RBUS_ERROR_SUCCESS;

    if (rbus_handle == NULL)
    {
        CcspTraceError((" %s: rbus handle is NULL\n", __FUNCTION__));
        return -1;
    }

    CcspTraceInfo(("Registering MLO RFC parameter %s\n", LMLITE_MLO_RFC_PARAM));
    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, Registering MLO RFC parameter %s \n", LMLITE_MLO_RFC_PARAM));

    rbusDataElement_t dataElements[1] = {
      {LMLITE_MLO_RFC_PARAM, RBUS_ELEMENT_TYPE_PROPERTY, {lmLiteMLO_RfcGetHandler, lmLiteMLO_RfcSetHandler, NULL, NULL, NULL, NULL}}
    };

    ret = rbus_regDataElements(rbus_handle, 1, dataElements);

    if (ret != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError((" %s: rbus_regDataElements failed with error %d\n", __FUNCTION__, ret));
        return -1;
    }
    return 0;
}

#ifdef LPM_MANAGER_SUPPORT
/**
 * @brief RBUS Get handler for the ActiveWiFiClientsPresent event parameter
 */
static rbusError_t lmLiteActiveWifiClientsGetHandler(rbusHandle_t handle, rbusProperty_t property, rbusGetHandlerOptions_t* opts)
{
    (void)handle;
    (void)opts;

    const char *propertyName;
    propertyName = rbusProperty_GetName(property);
    if (propertyName == NULL)
    {
        CcspTraceError(("%s: Unable to handle get request for property\n", __FUNCTION__));
        return RBUS_ERROR_INVALID_INPUT;
    }

    if (strcmp(propertyName, LMLITE_ACTIVE_WIFI_CLIENTS_EVENT) != 0)
    {
        CcspTraceError(("%s: Unexpected parameter %s\n", __FUNCTION__, propertyName));
        return RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
    }

    bool active = lm_get_active_wifi_clients_present();

    rbusValue_t value;
    rbusValue_Init(&value);
    rbusValue_SetBoolean(value, active);
    rbusProperty_SetValue(property, value);
    rbusValue_Release(value);

    CcspTraceInfo(("RDKB_LOWPOWER: %s: %s value fetched is %s\n", __FUNCTION__, propertyName, active ? "true" : "false"));
    return RBUS_ERROR_SUCCESS;
}

/**
 * @brief RBUS Event subscribe handler for the ActiveWiFiClientsPresent event
 */
static rbusError_t lmLiteActiveWifiClientsEventSubHandler(rbusHandle_t handle, rbusEventSubAction_t action,
                                                          const char *eventName, rbusFilter_t filter,
                                                          int32_t interval, bool *autoPublish)
{
    (void)handle;
    (void)filter;
    (void)interval;

    if (autoPublish != NULL)
    {
        *autoPublish = false;
    }

    if (eventName == NULL)
    {
        CcspTraceError(("%s: eventName is NULL\n", __FUNCTION__));
        return RBUS_ERROR_INVALID_INPUT;
    }

    if (strcmp(eventName, LMLITE_ACTIVE_WIFI_CLIENTS_EVENT) != 0)
    {
        CcspTraceError(("%s: Unexpected event %s\n", __FUNCTION__, eventName));
        return RBUS_ERROR_ELEMENT_DOES_NOT_EXIST;
    }

    pthread_mutex_lock(&g_activeWifiClientsSubMutex);
    if (action == RBUS_EVENT_ACTION_SUBSCRIBE)
    {
        g_activeWifiClientsSubscribers++;
    }
    else if (g_activeWifiClientsSubscribers > 0)
    {
        g_activeWifiClientsSubscribers--;
    }
    CcspTraceInfo(("RDKB_LOWPOWER: %s: %s for event %s, subscribers=%d\n", __FUNCTION__,
                   (action == RBUS_EVENT_ACTION_SUBSCRIBE) ? "subscribe" : "unsubscribe",
                   eventName, g_activeWifiClientsSubscribers));
    pthread_mutex_unlock(&g_activeWifiClientsSubMutex);
    return RBUS_ERROR_SUCCESS;
}

/**
 * @brief Check whether the ActiveWiFiClientsPresent event has subscribers
 */
bool hasActiveWifiClientsSubscribers(void)
{
    bool hasSubscribers;
    int subscriberCount;
    pthread_mutex_lock(&g_activeWifiClientsSubMutex);
    subscriberCount = g_activeWifiClientsSubscribers;
    hasSubscribers = (subscriberCount > 0);
    pthread_mutex_unlock(&g_activeWifiClientsSubMutex);
    CcspTraceInfo(("RDKB_LOWPOWER: %s: ActiveWiFiClientsPresent subscribers=%d, present=%s\n",
                   __FUNCTION__, subscriberCount, hasSubscribers ? "true" : "false"));
    return hasSubscribers;
}

/**
 * @brief Register the ActiveWiFiClientsPresent RBUS event element
 */
int regActiveWifiClientsEvent(void)
{
    rbusError_t ret = RBUS_ERROR_SUCCESS;

    if (rbus_handle == NULL)
    {
        CcspTraceError((" %s: rbus handle is NULL\n", __FUNCTION__));
        return -1;
    }

    CcspTraceInfo(("RDKB_LOWPOWER: Registering event %s\n", LMLITE_ACTIVE_WIFI_CLIENTS_EVENT));
    rbusDataElement_t dataElements[1] = {
      {LMLITE_ACTIVE_WIFI_CLIENTS_EVENT, RBUS_ELEMENT_TYPE_EVENT, {lmLiteActiveWifiClientsGetHandler, NULL, NULL, NULL, lmLiteActiveWifiClientsEventSubHandler, NULL}}
    };

    ret = rbus_regDataElements(rbus_handle, WIFI_CLIENTS_DATA_ELEM_COUNT, dataElements);
    if (ret != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError((" %s: rbus_regDataElements failed for %s with error %d\n", __FUNCTION__, LMLITE_ACTIVE_WIFI_CLIENTS_EVENT, ret));
        return -1;
    }
    CcspTraceInfo(("RDKB_LOWPOWER: Registered event %s\n", LMLITE_ACTIVE_WIFI_CLIENTS_EVENT));
    return 0;
}

/**
 * @brief Publish the ActiveWiFiClientsPresent RBUS event
 */
rbusError_t publishActiveWifiClientsEvent(bool active, bool previous)
{
    rbusEvent_t event;
    rbusObject_t data;
    rbusValue_t value;
    rbusValue_t oldValue;
    rbusError_t rc = RBUS_ERROR_SUCCESS;

    if (rbus_handle == NULL)
    {
        CcspTraceError((" %s: rbus handle is NULL\n", __FUNCTION__));
        return RBUS_ERROR_NOT_INITIALIZED;
    }

    rbusValue_Init(&value);
    rbusValue_SetBoolean(value, active);

    rbusValue_Init(&oldValue);
    rbusValue_SetBoolean(oldValue, previous);

    rbusObject_Init(&data, NULL);
    /* RBUS_EVENT_VALUE_CHANGED requires "value" and "oldValue" properties */
    rbusObject_SetValue(data, "value", value);
    rbusObject_SetValue(data, "oldValue", oldValue);

    event.name = LMLITE_ACTIVE_WIFI_CLIENTS_EVENT;
    event.data = data;
    event.type = RBUS_EVENT_VALUE_CHANGED;

    CcspTraceInfo(("RDKB_LOWPOWER: %s: Publishing %s=%s\n", __FUNCTION__, LMLITE_ACTIVE_WIFI_CLIENTS_EVENT,
                   active ? "true" : "false"));
    rc = rbusEvent_Publish(rbus_handle, &event);

    rbusValue_Release(value);
    rbusValue_Release(oldValue);
    rbusObject_Release(data);

    if (rc == RBUS_ERROR_NOSUBSCRIBERS)
    {
        CcspTraceInfo(("RDKB_LOWPOWER: %s: no subscribers for %s\n", __FUNCTION__, LMLITE_ACTIVE_WIFI_CLIENTS_EVENT));
        rc = RBUS_ERROR_SUCCESS;
    }
    else if (rc != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError((" RDKB_LOWPOWER: %s: rbusEvent_Publish failed for %s, err %d\n", __FUNCTION__, LMLITE_ACTIVE_WIFI_CLIENTS_EVENT, rc));
    }
    else
    {
        CcspTraceInfo(("RDKB_LOWPOWER: %s: Published %s successfully\n", __FUNCTION__, LMLITE_ACTIVE_WIFI_CLIENTS_EVENT));
    }
    return rc;
}
#endif /* LPM_MANAGER_SUPPORT */

char* GetRbusString(const char* param)
{
    rbusValue_t value = NULL;
    char* newValue = NULL;

    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, LMLite %s param=%s\n", __FUNCTION__, param ? param : "NULL"));

    if (!param)
    {
        CcspTraceError(("LMLite %s param is NULL\n", __FUNCTION__));
        return NULL;
    }

    if (rbus_handle == NULL)
    {
        CcspTraceError((" %s: rbus handle is NULL\n", __FUNCTION__));
        return NULL;
    }

    if (rbus_get(rbus_handle, param, &value) != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError(("LMLite %s rbus_get failed for param=%s\n", __FUNCTION__, param));
        return NULL;
    }

    newValue = rbusValue_ToString(value, NULL, 0);
    if(newValue == NULL)
    {
        CcspTraceError(("LMLite %s rbusValue_ToString failed for param=%s\n", __FUNCTION__, param));
    }
    CcspLMLiteConsoleTrace(("RDK_LOG_DEBUG, LMLite %s value=%s\n", __FUNCTION__, newValue ? newValue : "NULL"));

    rbusValue_Release(value);
    return newValue;
}
