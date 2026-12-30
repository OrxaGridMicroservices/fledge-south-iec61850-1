#include "datapoint.h"
#include "iec61850_client_config.hpp"
#include "iec61850_client_connection.hpp"
#include "libiec61850/mms_common.h"
#include "libiec61850/mms_value.h"
#include <iec61850.hpp>
#include <libiec61850/hal_thread.h>
#include <libiec61850/iec61850_client.h>
#include <libiec61850/iec61850_common.h>
#include <libiec61850/mms_type_spec.h>
#include <algorithm>
#include <utility>

FunctionalConstraint
stringToFunctionalConstraint (const std::string& str)
{
    static const std::unordered_map<std::string, FunctionalConstraint> mapping{
        { "ST", IEC61850_FC_ST },    { "MX", IEC61850_FC_MX },
        { "SP", IEC61850_FC_SP },    { "SV", IEC61850_FC_SV },
        { "CF", IEC61850_FC_CF },    { "DC", IEC61850_FC_DC },
        { "SG", IEC61850_FC_SG },    { "SE", IEC61850_FC_SE },
        { "SR", IEC61850_FC_SR },    { "OR", IEC61850_FC_OR },
        { "BL", IEC61850_FC_BL },    { "EX", IEC61850_FC_EX },
        { "CO", IEC61850_FC_CO },    { "US", IEC61850_FC_US },
        { "MS", IEC61850_FC_MS },    { "RP", IEC61850_FC_RP },
        { "BR", IEC61850_FC_BR },    { "LG", IEC61850_FC_LG },
        { "GO", IEC61850_FC_GO },    { "ALL", IEC61850_FC_ALL },
        { "NONE", IEC61850_FC_NONE }
    };
    auto it = mapping.find (str);
    if (it != mapping.end ())
    {
        return it->second;
    }
    else
    {
        return IEC61850_FC_NONE;
    }
}

static const std::unordered_map<std::string, CDCTYPE> cdcMap
    = { { "SpsTyp", SPS }, { "DpsTyp", DPS }, { "BscTyp", BSC },
        { "MvTyp", MV },   { "SpcTyp", SPC }, { "DpcTyp", DPC },
        { "ApcTyp", APC }, { "IncTyp", INC }, { "InsTyp", INS },
        { "SpgTyp", SPG }, { "EnsTyp", ENS }, { "AsgTyp", ASG },
        { "IngTyp", ING } };

static bool
isCommandCdcType (CDCTYPE type)
{
    return type >= SPC && type < SPG;
}


static long
getValueInt (Datapoint* dp)
{
    DatapointValue const& dpv = dp->getData ();

    if (dpv.getType () == DatapointValue::T_INTEGER)
    {
        return dpv.toInt ();
    }
    else
    {
        Iec61850Utility::log_error ("Value is not int %s",
                                    dp->toJSONProperty ().c_str ());
    }
    return -1;
}

static Datapoint*
getCdc (Datapoint* dp)
{
    DatapointValue& dpv = dp->getData ();

    if (dpv.getType () != DatapointValue::T_DP_DICT)
    {
        Iec61850Utility::log_error ("Datapoint is not a dictionary %s",
                                    dp->getName ().c_str ());
    }

    std::vector<Datapoint*> const* datapoints = dpv.getDpVec ();

    for (Datapoint* child : *datapoints)
    {
        if (IEC61850ClientConfig::getCdcTypeFromString (child->getName ())
            != -1)
        {
            return child;
        }
    }

    return nullptr;
}

static Datapoint*
getChild (Datapoint* dp, const std::string& name)
{
    Datapoint* childDp = nullptr;

    DatapointValue& dpv = dp->getData ();

    if (dpv.getType () != DatapointValue::T_DP_DICT)
    {
        Iec61850Utility::log_warn ("Datapoint not a dictionary");
        return nullptr;
    }

    std::vector<Datapoint*> const* datapoints = dpv.getDpVec ();

    if (!datapoints)
    {
        Iec61850Utility::log_warn ("datapoints is nullptr");
        return nullptr;
    }

    for (auto child : *datapoints)
    {
        if (child->getName () == name)
        {
            childDp = child;
            break;
        }
    }

    return childDp;
}

/* Like getChild, but an absent child is normal (no warning). */
static Datapoint*
getOptionalChild (Datapoint* dp, const std::string& name)
{
    DatapointValue& dpv = dp->getData ();
    if (dpv.getType () != DatapointValue::T_DP_DICT || !dpv.getDpVec ())
        return nullptr;
    for (auto child : *dpv.getDpVec ())
        if (child->getName () == name)
            return child;
    return nullptr;
}

static std::string
getValueStr (Datapoint* dp)
{
    const DatapointValue& dpv = dp->getData ();

    if (dpv.getType () == DatapointValue::T_STRING)
    {
        return dpv.toStringValue ();
    }
    else
    {
        Iec61850Utility::log_error (
            ("datapoint " + dp->getName () + " has mot a std::string value")
                .c_str ());
    }

    return nullptr;
}

static Datapoint*
createDp (const std::string& name)
{
    auto* datapoints = new std::vector<Datapoint*>;

    DatapointValue dpv (datapoints, true);

    auto* dp = new Datapoint (name, dpv);

    return dp;
}

template <class T>
static Datapoint*
createDpWithValue (const std::string& name, const T value)
{
    DatapointValue dpv (value);

    auto* dp = new Datapoint (name, dpv);

    return dp;
}

static Datapoint*
addElement (Datapoint* dp, const std::string& name)
{
    DatapointValue& dpv = dp->getData ();

    std::vector<Datapoint*>* subDatapoints = dpv.getDpVec ();

    Datapoint* element = createDp (name);

    if (element)
    {
        subDatapoints->push_back (element);
    }

    return element;
}

template <class T>
static Datapoint*
addElementWithValue (Datapoint* dp, const std::string& name, const T value)
{
    DatapointValue& dpv = dp->getData ();

    std::vector<Datapoint*>* subDatapoints = dpv.getDpVec ();

    Datapoint* element = createDpWithValue (name, value);

    if (element)
    {
        subDatapoints->push_back (element);
    }

    return element;
}

const std::map<CDCTYPE, std::string> cdcToStrMap
    = { { SPS, "SpsTyp" }, { DPS, "DpsTyp" }, { BSC, "BscTyp" },
        { MV, "MvTyp" },   { SPC, "SpcTyp" }, { DPC, "DpcTyp" },
        { APC, "ApcTyp" }, { INC, "IncTyp" }, { INS, "InsTyp" },
        { ENS, "EnsTyp" }, { SPG, "SpgTyp" }, { ASG, "AsgTyp" },
        { ING, "IngTyp" } };
const std::map<CDCTYPE, PIVOTROOT> rootMap
    = { { SPS, GTIS }, { DPS, GTIS }, { BSC, GTIS }, { INS, GTIS },
        { ENS, GTIS }, { MV, GTIM },  { SPC, GTIS }, { DPC, GTIS },
        { APC, GTIM }, { INC, GTIS }, { ASG, GTIM }, { SPG, GTIS },
        { ING, GTIS} };

const std::map<PIVOTROOT, std::string> rootToStrMap
    = { { GTIM, "GTIM" }, { GTIS, "GTIS" }, { GTIC, "GTIC" } };

IEC61850Client::IEC61850Client (IEC61850* iec61850,
                                IEC61850ClientConfig* iec61850_client_config)
    : m_config (iec61850_client_config), m_iec61850 (iec61850), firstTimeConnect(true)
{
}

IEC61850Client::~IEC61850Client () { stop (); }

void
IEC61850Client::stop ()
{
    if (!m_started)
    {
        return;
    }

    m_started = false;

    if (m_monitoringThread != nullptr)
    {
        m_monitoringThread->join ();
        delete m_monitoringThread;
        m_monitoringThread = nullptr;
    }

    if(lastEntryId){
        MmsValue_delete(lastEntryId);
        lastEntryId = nullptr;
    }
}

int
IEC61850Client::getRootFromCDC (const CDCTYPE cdc)
{
    auto it = rootMap.find (cdc);
    if (it != rootMap.end ())
    {
        return it->second;
    }
    return -1;
}

// LCOV_EXCL_START
void
IEC61850Client::logIedClientError (IedClientError err,
                                   const std::string& info) const
{
    Iec61850Utility::log_error ("In here : %s", info.c_str ());
    switch (err)
    {
    case IED_ERROR_OK:
        Iec61850Utility::log_info (
            "No error occurred - service request has been successful");
        break;
    case IED_ERROR_NOT_CONNECTED:
        Iec61850Utility::log_error (
            "Service request can't be executed because the client is not "
            "yet connected");
        break;
    case IED_ERROR_ALREADY_CONNECTED:
        Iec61850Utility::log_error ("Connect service not executed because "
                                    "the client is already connected");
        break;
    case IED_ERROR_CONNECTION_LOST:
        Iec61850Utility::log_error ("Service request can't be executed "
                                    "due to a loss of connection");
        break;
    case IED_ERROR_SERVICE_NOT_SUPPORTED:
        Iec61850Utility::log_error (
            "The service or some given parameters are not supported by "
            "the client stack or by the server");
        break;
    case IED_ERROR_CONNECTION_REJECTED:
        Iec61850Utility::log_error ("Connection rejected by server");
        break;
    case IED_ERROR_OUTSTANDING_CALL_LIMIT_REACHED:
        Iec61850Utility::log_error ("Cannot send request because "
                                    "outstanding call limit is reached");
        break;
    case IED_ERROR_USER_PROVIDED_INVALID_ARGUMENT:
        Iec61850Utility::log_error (
            "API function has been called with an invalid argument");
        break;
    case IED_ERROR_ENABLE_REPORT_FAILED_DATASET_MISMATCH:
        Iec61850Utility::log_error (
            "Enable report failed due to dataset mismatch");
        break;
    case IED_ERROR_OBJECT_REFERENCE_INVALID:
        Iec61850Utility::log_error ("Provided object reference is invalid");
        break;
    case IED_ERROR_UNEXPECTED_VALUE_RECEIVED:
        Iec61850Utility::log_error ("Received object is of unexpected type");
        break;
    case IED_ERROR_TIMEOUT:
        Iec61850Utility::log_error (
            "Communication to the server failed with a timeout");
        break;
    case IED_ERROR_ACCESS_DENIED:
        Iec61850Utility::log_error (
            "Access to the requested object/service was denied by the "
            "server");
        break;
    case IED_ERROR_OBJECT_DOES_NOT_EXIST:
        Iec61850Utility::log_error (
            "Server reported that the requested object does not exist");
        break;
    case IED_ERROR_OBJECT_EXISTS:
        Iec61850Utility::log_error (
            "Server reported that the requested object already exists");
        break;
    case IED_ERROR_OBJECT_ACCESS_UNSUPPORTED:
        Iec61850Utility::log_error (
            "Server does not support the requested access method");
        break;
    case IED_ERROR_TYPE_INCONSISTENT:
        Iec61850Utility::log_error (
            "Server expected an object of another type");
        break;
    case IED_ERROR_TEMPORARILY_UNAVAILABLE:
        Iec61850Utility::log_error (
            "Object or service is temporarily unavailable");
        break;
    case IED_ERROR_OBJECT_UNDEFINED:
        Iec61850Utility::log_error (
            "Specified object is not defined in the server");
        break;
    case IED_ERROR_INVALID_ADDRESS:
        Iec61850Utility::log_error ("Specified address is invalid");
        break;
    case IED_ERROR_HARDWARE_FAULT:
        Iec61850Utility::log_error ("Service failed due to a hardware fault");
        break;
    case IED_ERROR_TYPE_UNSUPPORTED:
        Iec61850Utility::log_error (
            "Requested data type is not supported by the server");
        break;
    case IED_ERROR_OBJECT_ATTRIBUTE_INCONSISTENT:
        Iec61850Utility::log_error ("Provided attributes are inconsistent");
        break;
    case IED_ERROR_OBJECT_VALUE_INVALID:
        Iec61850Utility::log_error ("Provided object value is invalid");
        break;
    case IED_ERROR_OBJECT_INVALIDATED:
        Iec61850Utility::log_error ("Object is invalidated");
        break;
    case IED_ERROR_MALFORMED_MESSAGE:
        Iec61850Utility::log_error (
            "Received an invalid response message from the server");
        break;
    case IED_ERROR_SERVICE_NOT_IMPLEMENTED:
        Iec61850Utility::log_error ("Service not implemented");
        break;
    case IED_ERROR_UNKNOWN:
        Iec61850Utility::log_error ("Unknown error");
        break;
    }
}

uint64_t
PivotTimestamp::GetCurrentTimeInMs ()
{
    struct timeval now;

    gettimeofday (&now, nullptr);

    return ((uint64_t)now.tv_sec * 1000LL) + (now.tv_usec / 1000);
}

void
PivotTimestamp::handleTimeQuality (Datapoint* timeQuality)
{
    DatapointValue& dpv = timeQuality->getData ();

    if (dpv.getType () == DatapointValue::T_DP_DICT)
    {
        std::vector<Datapoint*> const* datapoints = dpv.getDpVec ();

        for (Datapoint* child : *datapoints)
        {
            if (child->getName () == "clockFailure")
            {
                m_clockFailure = getValueInt (child) > 0;
            }
            else if (child->getName () == "clockNotSynchronized")
            {
                m_clockNotSynchronized = getValueInt (child) > 0;
            }
            else if (child->getName () == "leapSecondKnown")
            {
                m_leapSecondKnown = getValueInt (child) > 0;
            }
            else if (child->getName () == "timeAccuracy")
            {
                m_timeAccuracy = (int)getValueInt (child);
            }
        }
    }
}

PivotTimestamp::PivotTimestamp (Datapoint* timestampData)
{
    DatapointValue& dpv = timestampData->getData ();

    if (dpv.getType () == DatapointValue::T_DP_DICT)
    {
        std::vector<Datapoint*> const* datapoints = dpv.getDpVec ();

        for (Datapoint* child : *datapoints)
        {
            if (child->getName () == "SecondSinceEpoch")
            {
                auto secondSinceEpoch = (uint32_t)getValueInt (child);

                m_valueArray[0] = (secondSinceEpoch / 0x1000000 & 0xff);
                m_valueArray[1] = (secondSinceEpoch / 0x10000 & 0xff);
                m_valueArray[2] = (secondSinceEpoch / 0x100 & 0xff);
                m_valueArray[3] = (secondSinceEpoch & 0xff);
            }
            else if (child->getName () == "FractionOfSecond")
            {
                auto fractionOfSecond = (uint32_t)getValueInt (child);

                m_valueArray[4] = ((fractionOfSecond >> 16) & 0xff);
                m_valueArray[5] = ((fractionOfSecond >> 8) & 0xff);
                m_valueArray[6] = (fractionOfSecond & 0xff);
            }
            else if (child->getName () == "TimeQuality")
            {
                handleTimeQuality (child);
            }
        }
    }
}

PivotTimestamp::PivotTimestamp (uint64_t ms)
{
    auto timeval32 = (uint32_t)(ms / 1000LL);

    m_valueArray[0] = (timeval32 / 0x1000000 & 0xff);
    m_valueArray[1] = (timeval32 / 0x10000 & 0xff);
    m_valueArray[2] = (timeval32 / 0x100 & 0xff);
    m_valueArray[3] = (timeval32 & 0xff);

    uint32_t remainder = (ms % 1000LL);
    uint32_t fractionOfSecond = remainder * 16777 + ((remainder * 216) / 1000);

    m_valueArray[4] = ((fractionOfSecond >> 16) & 0xff);
    m_valueArray[5] = ((fractionOfSecond >> 8) & 0xff);
    m_valueArray[6] = (fractionOfSecond & 0xff);
}

void
PivotTimestamp::setTimeInMs (uint64_t ms)
{
    auto timeval32 = (uint32_t)(ms / 1000LL);

    m_valueArray[0] = (timeval32 / 0x1000000 & 0xff);
    m_valueArray[1] = (timeval32 / 0x10000 & 0xff);
    m_valueArray[2] = (timeval32 / 0x100 & 0xff);
    m_valueArray[3] = (timeval32 & 0xff);

    uint32_t remainder = (ms % 1000LL);
    uint32_t fractionOfSecond = remainder * 16777 + ((remainder * 216) / 1000);

    m_valueArray[4] = ((fractionOfSecond >> 16) & 0xff);
    m_valueArray[5] = ((fractionOfSecond >> 8) & 0xff);
    m_valueArray[6] = (fractionOfSecond & 0xff);
}

uint64_t
PivotTimestamp::getTimeInMs () const
{
    uint32_t timeval32;

    timeval32 = m_valueArray[3];
    timeval32 += m_valueArray[2] * 0x100;
    timeval32 += m_valueArray[1] * 0x10000;
    timeval32 += m_valueArray[0] * 0x1000000;

    uint32_t fractionOfSecond = 0;

    fractionOfSecond = (m_valueArray[4] << 16);
    fractionOfSecond += (m_valueArray[5] << 8);
    fractionOfSecond += (m_valueArray[6]);

    uint32_t remainder = fractionOfSecond / 16777;

    uint64_t msVal = (timeval32 * 1000LL) + remainder;

    return msVal;
}

int
PivotTimestamp::FractionOfSecond () const
{
    uint32_t fractionOfSecond = 0;

    fractionOfSecond = (m_valueArray[4] << 16);
    fractionOfSecond += (m_valueArray[5] << 8);
    fractionOfSecond += (m_valueArray[6]);

    return fractionOfSecond;
}

int
PivotTimestamp::SecondSinceEpoch () const
{
    int32_t timeval32;

    timeval32 = m_valueArray[3];
    timeval32 += m_valueArray[2] * 0x100;
    timeval32 += m_valueArray[1] * 0x10000;
    timeval32 += m_valueArray[0] * 0x1000000;

    return timeval32;
}
// LCOV_EXCL_STOP

void
IEC61850Client::start ()
{
    if (m_started)
        return;

    prepareConnections ();
    m_started = true;
    m_monitoringThread
        = new std::thread (&IEC61850Client::_monitoringThread, this);
}

void
IEC61850Client::prepareConnections ()
{
    std::lock_guard<std::mutex> lock (connectionsMutex);
    m_connections
        = std::make_shared<std::vector<IEC61850ClientConnection*> > ();
    for (const auto redgroup : m_config->GetConnections ())
    {
        Iec61850Utility::log_info ("Add connection: %s",
                                   redgroup->ipAddr.c_str ());
        OsiParameters* osiParameters = nullptr;
        if (redgroup->isOsiParametersEnabled)
            osiParameters = &redgroup->osiParameters;
        auto connection = new IEC61850ClientConnection (
            this, m_config, redgroup->ipAddr, redgroup->tcpPort, redgroup->tls,
            osiParameters);

        m_connections->push_back (connection);
    }
}

void
IEC61850Client::updateConnectionStatus (ConnectionStatus newState)
{
    std::lock_guard<std::mutex> lock (statusMutex);
    if (m_connStatus == newState)
        return;

    m_connStatus = newState;
}

void
IEC61850Client::_monitoringThread ()
{
    uint64_t qualityUpdateTimeout = 500; /* 500 ms */
    uint64_t qualityUpdateTimer = 0;
    bool qualityUpdated = false;
    bool firstConnected = false;

    if (m_started)
    {
        std::lock_guard<std::mutex> lock (m_activeConnectionMtx);
        for (auto clientConnection : *m_connections)
        {
            clientConnection->Start ();
        }
    }

    updateConnectionStatus (ConnectionStatus::NOT_CONNECTED);

    uint64_t backupConnectionStartTime
        = Hal_getTimeInMs () + BACKUP_CONNECTION_TIMEOUT;

    while (m_started)
    {
        std::unique_lock<std::mutex> lock (m_activeConnectionMtx);

        if (m_active_connection == nullptr
            || m_active_connection->Disconnected ())
        {
            bool foundOpenConnections = false;
            for (auto clientConnection : *m_connections)
            {
                backupConnectionStartTime
                    = Hal_getTimeInMs () + BACKUP_CONNECTION_TIMEOUT;

                foundOpenConnections = true;

                clientConnection->Connect ();

                m_active_connection = clientConnection;

                Iec61850Utility::log_debug ("Trying connection %s:%d",
                                            clientConnection->IP ().c_str (),
                                            clientConnection->Port ());

                auto start = std::chrono::high_resolution_clock::now ();
                auto timeout = std::chrono::milliseconds (
                    m_config->backupConnectionTimeout ());

                /* backupConnectionTimeout (default 5 s) is for "nothing is
                 * happening" only. While the connection is in progress
                 * (TCP connect, then the post-connect setup that reads the
                 * variable specs, datasets and RCBs of every point - well
                 * over 5 s for ~200 points) the connection thread has its own
                 * timeout and handles failures itself. Disconnecting a
                 * working connection mid-setup tore it down on every start
                 * and crashed the south service (local TestIED2, 2026-11-27). */
                while (!clientConnection->Connected ())
                {
                    auto now = std::chrono::high_resolution_clock::now ();
                    if (clientConnection->Connecting ())
                    {
                        start = now;   // in progress: restart the idle timer
                    }
                    else if (now - start > timeout)
                    {
                        clientConnection->Disconnect ();
                        m_active_connection = nullptr;
                        break;
                    }
                    Thread_sleep (10);
                }

                if (m_active_connection)
                {
                    break;
                }
            }
        }
        else
        {
            backupConnectionStartTime
                = Hal_getTimeInMs () + BACKUP_CONNECTION_TIMEOUT;
        }

        /* Do not hold the lock across the idle sleep: std::mutex is not fair,
         * so this loop re-took it at once and a GI request (triggerGI) waiting
         * on the same lock could starve for tens of seconds. */
        lock.unlock ();
        Thread_sleep (100);
    }

    for (auto& clientConnection : *m_connections)
    {
        std::lock_guard<std::mutex> lock (m_activeConnectionMtx);
        delete clientConnection;
    }

    m_connections->clear ();
}

void
IEC61850Client::sendData (const std::vector<Datapoint*>& datapoints,
                          const std::vector<std::string>& labels)
{
    int i = 0;

    for (Datapoint* item_dp : datapoints)
    {
        std::vector<Datapoint*> points;
        points.push_back (item_dp);

        m_iec61850->ingest (labels.at (i), points);
        i++;
    }
}

void
IEC61850Client::handleAllValues ()
{
    std::vector<std::string> labels;
    std::vector<Datapoint*> datapoints;

    for (const auto& pair : m_config->polledDatapoints ())
    {
        const std::shared_ptr<DataExchangeDefinition> def = pair.second;
        Iec61850Utility::log_debug ("Poll %s", def->objRef.c_str ());

        CDCTYPE typeId = def->cdcType;

        FunctionalConstraint fc = def->cdcType == MV || def->cdcType == APC
                                      ? IEC61850_FC_MX
                                      : IEC61850_FC_ST;

        /* def->objRef includes the DA suffix (e.g. "...Ind001.stVal"), but
         * a fresh read (mmsVal == nullptr, below) must be done at the DO
         * level to get the struct containing stVal/q/t that def->spec
         * (fetched at the DO level in m_setVarSpecs) describes - and the
         * DA name has to be passed separately as `attribute` so
         * MmsValue_getSubElement can find it, instead of the empty string
         * this used to pass (which never matches the CDC-specific
         * elementName, so every polled point always failed as
         * "No stVal/mag found"). */
        std::string doRef = def->objRef;
        std::string attribute;
        size_t firstDot = doRef.find ('.');
        if (firstDot != std::string::npos)
        {
            size_t secondDot = doRef.find ('.', firstDot + 1);
            if (secondDot != std::string::npos)
            {
                attribute = doRef.substr (secondDot + 1);
                doRef.erase (secondDot);
            }
        }

        /* sendData() below pairs labels[i] with datapoints[i] strictly by
         * position. m_handleMonitoringData only appends to `datapoints` on
         * success (e.g. it does nothing when the named attribute isn't
         * found) - pushing this point's label unconditionally, before
         * knowing whether it succeeded, desyncs the two vectors' indices
         * on the very first failure, silently mislabeling every point
         * polled afterwards for the rest of this cycle. Only record the
         * label once we know a datapoint was actually added for it. */
        size_t datapointsBefore = datapoints.size ();
        m_handleMonitoringData (doRef, datapoints, def->label, typeId,
                                nullptr, attribute, fc, 0);
        if (datapoints.size () > datapointsBefore)
        {
            labels.push_back (def->label);
        }
    }
    sendData (datapoints, labels);
}

void
IEC61850Client::handleValue (std::string objRef, MmsValue* mmsValue,
                             uint64_t timestamp)
{
    std::vector<std::string> labels;
    std::vector<Datapoint*> datapoints;

    Iec61850Utility::log_debug ("Handle value %s", objRef.c_str ());

    size_t secondDotPos = objRef.find ('.', objRef.find ('.') + 1);
    size_t bracketPos = objRef.find ('[');

    if (bracketPos == std::string::npos)
    {
        Iec61850Utility::log_error (
            "String parsing failed in handleValue for objRef: %s",
            objRef.c_str ());
        return;
    }

    std::string extracted;
    std::string fcString;
    FunctionalConstraint fcValue = IEC61850_FC_NONE;

    if (secondDotPos != std::string::npos)
    {
        extracted
            = objRef.substr (secondDotPos + 1, bracketPos - secondDotPos - 1);
    }

    fcString
        = objRef.substr (bracketPos + 1, objRef.find (']') - bracketPos - 1);
    fcValue = stringToFunctionalConstraint (fcString);

    /* Look up by the FULL DA-suffixed reference first. importExchangeConfig
     * keys m_exchangeDefinitionsObjRef by this full reference uniquely per
     * configured DA, so this correctly distinguishes multiple DAs configured
     * under the same DO (e.g. an ACT/ACD "Op" DO with separate general/
     * phsA/phsB/phsC points, each its own DataExchangeDefinition). Only a
     * genuinely DO-level-only dataset entry (single dot, no DA component at
     * all) needs the DO-level alias fallback below - using that alias
     * unconditionally would collapse every DA under a shared DO onto
     * whichever one happened to register the alias first. */
    std::string fullObjRef = objRef.substr (0, bracketPos);

    /* A DO-level dataset member (e.g. "LD/phsPTOC1.Str[ST]") carries the
     * whole data object - general, dirGeneral, phsA, phsB, phsC, ... - in
     * one struct. When several configured points sit under that DO, the
     * DO-level alias below resolves to only ONE of them (whichever
     * registered first), so every other point was dropped from every
     * report and only refreshed when polled (dockerfactory R112: 18 of 41
     * PROT points frozen once polling_interval went to 0). Decode each
     * configured point from the same struct instead.
     *
     * The same applies with a SINGLE point under the DO when another
     * configured point is registered on the DO itself - a control point
     * whose objref is the bare DO ("LD/XCBR1.Pos") next to the status point
     * "LD/XCBR1.Pos.stVal". The exact-match lookup further down resolves the
     * DO-level member to that control definition, so the status point never
     * produced a reading (dockerfactory FDR1BCU bay 205, 2026-12-30: the
     * whole status object was published as "..._Pos_Oper" and "..._Pos_stVal"
     * did not exist). Decode the points under the DO here, then fall through
     * so the DO-level definition keeps publishing as before. */
    if (secondDotPos == std::string::npos)
    {
        auto underDo = m_config->getExchangeDefinitionsUnder (fullObjRef);
        auto doDef = m_config->getExchangeDefinitionByObjRef (fullObjRef);
        /* the by-objref map also holds DO-level ALIASES of DA-suffixed
         * points, so only a definition whose own objref IS the DO counts */
        const bool doLevelDef = doDef && doDef->objRef == fullObjRef;
        if (underDo.size () > 1 || (!underDo.empty () && doLevelDef))
        {
            for (const auto& d : underDo)
            {
                std::vector<Datapoint*> dps;
                std::vector<std::string> lbls{ d->label };
                std::string attr = d->objRef.substr (fullObjRef.size () + 1);
                m_handleMonitoringData (fullObjRef, dps, d->label, d->cdcType,
                                        mmsValue, attr, fcValue, timestamp);
                if (!dps.empty ())
                    sendData (dps, lbls);
            }
            if (!doLevelDef)
                return;
        }
    }

    /* A SUB-OBJECT dataset member (e.g. "LD/MMXU1.A.phsA[MX]", how the R112
     * METER dataset lists its three-phase values) delivers only that CMV
     * struct (cVal, q, t) - not the whole data object. The generic path
     * below takes the attribute from the report's own reference ("phsA")
     * and the type spec of the WHOLE object, so neither matches the value and
     * every sample failed with "No mag found" (and two points under the same
     * member collapsed onto one definition). For analog points configured
     * deeper than the member (path below it of 3+ segments, "cVal.mag.f"),
     * decode each from the member's own value and type spec. Anything this
     * does not handle falls through to the generic path unchanged. */
    if (secondDotPos != std::string::npos)
    {
        bool handledBelow = false;
        for (const auto& d : m_config->getExchangeDefinitionsUnder (fullObjRef))
        {
            if (!d->spec || (d->cdcType != MV && d->cdcType != APC))
                continue;
            std::string attr = d->objRef.substr (fullObjRef.size () + 1);
            size_t dots = std::count (attr.begin (), attr.end (), '.');
            if (dots < 2)
                continue;

            /* The configured point's DO-level reference, and the member's
             * path relative to it, locate the member's spec inside d->spec
             * (which describes the whole data object). */
            std::string cfgDo = d->objRef;
            size_t cd1 = cfgDo.find ('.');
            size_t cd2 = cd1 == std::string::npos ? cd1 : cfgDo.find ('.', cd1 + 1);
            if (cd2 == std::string::npos)
                continue;
            cfgDo.erase (cd2);
            if (fullObjRef.size () <= cfgDo.size ()
                || fullObjRef.compare (0, cfgDo.size (), cfgDo) != 0)
                continue;
            std::string rel = fullObjRef.substr (cfgDo.size () + 1);

            MmsVariableSpecification* memberSpec = d->spec;
            for (size_t from = 0; memberSpec && from <= rel.size ();)
            {
                size_t dot = rel.find ('.', from);
                std::string seg = rel.substr (
                    from, dot == std::string::npos ? std::string::npos : dot - from);
                memberSpec = MmsVariableSpecification_getChildSpecificationByName (
                    memberSpec, seg.c_str (), nullptr);
                if (dot == std::string::npos)
                    break;
                from = dot + 1;
            }
            if (!memberSpec)
                continue;

            std::vector<Datapoint*> dps;
            std::vector<std::string> lbls{ d->label };
            Quality q = extractQuality (mmsValue, memberSpec, attr);
            if (processDatapoint (d->cdcType, dps, d->label, d->objRef,
                                  mmsValue, memberSpec, q, timestamp, attr)
                && !dps.empty ())
            {
                sendData (dps, lbls);
                handledBelow = true;
            }
        }
        if (handledBelow)
            return;
    }

    std::shared_ptr<DataExchangeDefinition> def
        = m_config->getExchangeDefinitionByObjRef (fullObjRef);

    if (secondDotPos != std::string::npos)
    {
        objRef.erase (secondDotPos);
    }
    else
    {
        objRef.erase (bracketPos);
    }

    if (!def)
    {
        def = m_config->getExchangeDefinitionByObjRef (objRef);
        /* The DO-level alias may only serve a member that CONTAINS the
         * configured point: a DO-level member, or a DA-level member whose
         * path is a prefix of the configured objRef (e.g. member
         * "MMXU1.PPV.phsAB", point "MMXU1.PPV.phsAB.cVal.mag.f"). A SIBLING
         * DA the relay also puts in the dataset but RDSS did not select
         * (e.g. "PTOV1.Str.dirGeneral" next to the configured
         * "PTOV1.Str.general") must NOT be routed to that point: its value
         * (an INTEGER here) was decoded into the BOOLEAN point as a junk
         * byte (192/64) and raised a DI alarm on every report
         * (dockerfactory FDR1_BCU, 2026-11-26/27). */
        if (def && secondDotPos != std::string::npos)
        {
            const std::string& cfg = def->objRef;
            bool contains = cfg == fullObjRef
                            || (cfg.size () > fullObjRef.size ()
                                && cfg.compare (0, fullObjRef.size (), fullObjRef) == 0
                                && cfg[fullObjRef.size ()] == '.');
            if (!contains)
            {
                Iec61850Utility::log_debug (
                    "Ignoring unselected dataset member %s (not part of %s)",
                    fullObjRef.c_str (), cfg.c_str ());
                return;
            }
        }
    }

    if (!def)
    {
        Iec61850Utility::log_debug ("No exchange definition found for %s",
                                    objRef.c_str ());
        return;
    }

    CDCTYPE typeId = def->cdcType;

    labels.push_back (def->label);

    /* `extracted` above is derived from the *incoming report's own* FCDA
     * reference and, now that `def` is resolved per-DA above, is already
     * correct whenever the report entry names a DA at all. Only a DO-level
     * dataset entry (e.g. "LD/LN.DO[ST]", one dot) has no DA component and
     * comes out empty - fall back to def->objRef (the config's own,
     * authoritative reference) for that case only, same DO-level truncation
     * the polling path (handleAllValues) already applies. Unconditionally
     * overwriting `extracted` from def->objRef here previously discarded a
     * correct per-report attribute in favor of whichever DA's definition
     * happened to win the DO-level alias, breaking every other DA sharing
     * that DO (e.g. ACT/ACD "Op"'s general/phsA/phsB/phsC all resolving to
     * one DA's attribute, so only that one ever decoded correctly). */
    std::string doRef = def->objRef;
    std::string attribute = extracted;
    size_t defFirstDot = doRef.find ('.');
    if (defFirstDot != std::string::npos)
    {
        size_t defSecondDot = doRef.find ('.', defFirstDot + 1);
        if (defSecondDot != std::string::npos)
        {
            if (attribute.empty ())
                attribute = doRef.substr (defSecondDot + 1);
            doRef.erase (defSecondDot);
        }
    }

    m_handleMonitoringData (doRef, datapoints, def->label, typeId,
                            mmsValue, attribute, fcValue, timestamp);

    /* datapoints stays empty when value-processing fails (e.g. the DA
     * named by `attribute` isn't found in the struct read back) -
     * datapoints[0] here was an unconditional out-of-bounds access on
     * that empty vector, segfaulting instead of just skipping this
     * report entry. */
    if (!datapoints.empty ())
    {
        Iec61850Utility::log_debug ("Send %s",
                                    datapoints[0]->toJSONProperty ().c_str ());
        sendData (datapoints, labels);
    }
}

void
IEC61850Client::m_handleMonitoringData (
    const std::string& objRef, std::vector<Datapoint*>& datapoints,
    const std::string& label, CDCTYPE type, MmsValue* mmsVal,
    const std::string& attribute, FunctionalConstraint fc, uint64_t timestamp)
{
    if (!m_active_connection)
    {
        Iec61850Utility::log_error ("No active connection");
        return;
    }

    IedClientError error;
    MmsValue* mmsvalue
        = mmsVal
              ? mmsVal
              : m_active_connection->readValue (&error, objRef.c_str (), fc);

    if (!mmsvalue)
    {
        logIedClientError (error, "Get MmsValue " + objRef);
        return;
    }

    auto def = m_config->getExchangeDefinitionByObjRef (objRef);
    if (!def || !def->spec)
    {
        Iec61850Utility::log_error ("Invalid definition/spec for %s",
                                    objRef.c_str ());
        cleanUpMmsValue (mmsVal, mmsvalue);
        return;
    }

    Quality quality = extractQuality (mmsvalue, def->spec, attribute);
    uint64_t ts;
    
    if (!mmsVal)
        ts = extractTimestamp (mmsvalue, def->spec, attribute);
    else
        ts = timestamp;

    if(attribute == "q"){
        if(!def->valueSet){
            Iec61850Utility::log_debug("Value for %s not yet set, sending only quality", objRef.c_str());
            datapoints.push_back (m_createDatapoint (label, objRef, 0, quality, timestamp, false));
            cleanUpMmsValue (mmsVal, mmsvalue);
            return;
        }
        else{
            datapoints.push_back (m_createDatapoint (label, objRef, def->hasIntValue ? def->lastValue.intVal : def->lastValue.floatVal, quality, timestamp, true));
            cleanUpMmsValue (mmsVal, mmsvalue);
            return;
        }
    }
    if (!processDatapoint (type, datapoints, label, objRef, mmsvalue,
                           def->spec, quality, ts, attribute))
    {
        Iec61850Utility::log_error ("Error processing datapoint %s",
                                    objRef.c_str ());
    }

    cleanUpMmsValue (mmsVal, mmsvalue);
}

Quality
IEC61850Client::extractQuality (MmsValue* mmsvalue,
                                MmsVariableSpecification* varSpec,
                                const std::string& attribute)
{
    MmsValue const* qualityMms
        = MmsValue_getSubElement (mmsvalue, varSpec, (char*)"q");
    return (!qualityMms && attribute != "q")
               ? QUALITY_VALIDITY_GOOD
               : Quality_fromMmsValue ( attribute == "q" ? mmsvalue : qualityMms);
}

uint64_t
IEC61850Client::extractTimestamp (MmsValue* mmsvalue,
                                  MmsVariableSpecification* varSpec,
                                  const std::string& attribute)
{
    MmsValue const* timestampMms
        = MmsValue_getSubElement (mmsvalue, varSpec, (char*)"t");
    return (!timestampMms && attribute != "t")
               ? PivotTimestamp::GetCurrentTimeInMs ()
               : MmsValue_getUtcTimeInMs (timestampMms);
}

bool
IEC61850Client::processDatapoint (
    CDCTYPE type, std::vector<Datapoint*>& datapoints,
    const std::string& label, const std::string& objRef, MmsValue* mmsvalue,
    MmsVariableSpecification* varSpec, Quality quality, uint64_t timestamp,
    const std::string& attribute)
{    
    switch (type)
    {
    case SPC:
    case SPS:
        return processBooleanType (datapoints, label, objRef, mmsvalue,
                                   varSpec, quality, timestamp, attribute,
                                   "stVal");
    case BSC:
        return processBSCType (datapoints, label, objRef, mmsvalue, varSpec,
                               quality, timestamp, attribute, "valWTr");
    case MV:
        return processAnalogType (datapoints, label, objRef, mmsvalue, varSpec,
                                  quality, timestamp, attribute, "mag");
    case APC:
        return processAnalogType (datapoints, label, objRef, mmsvalue, varSpec,
                                  quality, timestamp, attribute, "mxVal");
    case ENS:
    case INS:
    case DPS:
    case DPC:
    case INC:
        return processIntegerType (datapoints, label, objRef, mmsvalue,
                                   varSpec, quality, timestamp, attribute,
                                   "stVal");
    default:
        return false;
    }
}

void
IEC61850Client::cleanUpMmsValue (MmsValue* originalMmsVal,
                                 MmsValue* usedMmsVal)
{
    if (usedMmsVal && !originalMmsVal)
        MmsValue_delete (usedMmsVal);
}

/* One decoder for every status point, whatever CDC it was configured with:
 * the value is taken by the element's real MMS type. The CDC configured in
 * RDSS (SpsTyp/DpsTyp/...) only chooses the PIVOT shape; it must never decide
 * HOW the bytes are read. Reading by the configured CDC instead gave junk for
 * every mismatch: an INTEGER enum (Str.dirNeut, Str.dirGeneral) read as a
 * boolean became a raw byte 16..224, a Dbpos bit-string read as a boolean
 * became 2, and the same bit-string read as an integer became 0. */
bool
IEC61850Client::m_decodeStatusValue (MmsValue const* element,
                                     const std::string& objRef, long& value)
{
    if (!element)
        return false;
    switch (MmsValue_getType (element))
    {
    case MMS_BOOLEAN:
        value = MmsValue_getBoolean (element) ? 1 : 0;
        return true;
    case MMS_INTEGER:
    case MMS_UNSIGNED:
        value = MmsValue_toInt32 (element);
        return true;
    case MMS_BIT_STRING:   // Dbpos: 00 intermediate, 01 off, 10 on, 11 bad
        value = (long)MmsValue_getBitStringAsIntegerBigEndian (
            (MmsValue*)element);
        return true;
    default:
        Iec61850Utility::log_warn (
            "Status value of %s has MMS type %d, not boolean/integer/"
            "bit-string - skipped",
            objRef.c_str (), (int)MmsValue_getType (element));
        return false;
    }
}

bool
IEC61850Client::processBooleanType (
    std::vector<Datapoint*>& datapoints, const std::string& label,
    const std::string& objRef, MmsValue* mmsvalue,
    MmsVariableSpecification* varSpec, Quality quality, uint64_t timestamp,
    const std::string& attribute, const char* elementName)
{
    /* Some CDCs (e.g. ACD/ACT "Str"/"Op" DOs) carry their boolean under a
     * name other than the CDC-generic default (e.g. "general", or a
     * per-phase "phsA"/"phsB"/"phsC"), which the config's own objRef DA
     * suffix already names via `attribute`. Try that first; only fall
     * back to the CDC-generic elementName (and then the bare-mmsvalue
     * case) for objRefs that don't specify a more precise attribute. */
    MmsValue const* element
        = (!attribute.empty () && attribute != elementName)
              ? MmsValue_getSubElement (mmsvalue, varSpec,
                                        (char*)attribute.c_str ())
              : nullptr;
    if (!element)
        element = MmsValue_getSubElement (mmsvalue, varSpec, (char*)elementName);
    if (!element)
    {
        /* A DA-level FCDA (e.g. objRef's own suffix naming "phsA" directly,
         * not just the DO as a whole) reports back the scalar leaf value
         * itself, not a struct to extract a sub-element from - varSpec here
         * still describes the DO-level struct (m_setVarSpecs always fetches
         * at DO level), so MmsValue_getSubElement() on a non-structured
         * mmsvalue can never find anything, regardless of which attribute
         * name was asked for. Previously this bare-mmsvalue case only
         * kicked in when attribute==elementName (the CDC-generic default,
         * e.g. plain SPS "stVal"), so any other configured attribute name
         * on a bare value - e.g. ACD/ACT "general"/"phsA"/"phsB"/"phsC" -
         * fell through to the error below even though mmsvalue was
         * perfectly readable as the answer directly. */
        if (attribute == elementName || MmsValue_getType (mmsvalue) != MMS_STRUCTURE)
        {
            element = mmsvalue;
        }
        else
        {
            Iec61850Utility::log_error ("No %s found %s", elementName,
                                        objRef.c_str ());
            return false;
        }
    }
    /* Decode by the element's REAL MMS type. MmsValue_getBoolean() on a
     * non-boolean returns a raw byte (an INTEGER enum such as dirNeut came
     * out as 16..224, a Dbpos bit-string as 2). */
    long value;
    if (!m_decodeStatusValue (element, objRef, value))
        return false;
    auto def = m_config->getExchangeDefinitionByObjRef (objRef);
    def->lastValue.intVal = value;
    def->valueSet = true;

    datapoints.push_back (
        m_createDatapoint (label, objRef, value, quality, timestamp, true));
    return true;
}

bool
IEC61850Client::processBSCType (std::vector<Datapoint*>& datapoints,
                                const std::string& label,
                                const std::string& objRef, MmsValue* mmsvalue,
                                MmsVariableSpecification* varSpec,
                                Quality quality, uint64_t timestamp,
                                const std::string& attribute,
                                const char* elementName)
{
    MmsValue* element
        = MmsValue_getSubElement (mmsvalue, varSpec, (char*)elementName);
    if (!element)
    {
        if (attribute == elementName)
        {
            element = mmsvalue;
        }
        else
        {
            Iec61850Utility::log_error ("No %s found %s", elementName,
                                        objRef.c_str ());
            return false;
        }
    }

    varSpec = MmsVariableSpecification_getChildSpecificationByName (
        varSpec, elementName, nullptr);
    MmsValue const* posVal
        = MmsValue_getSubElement (element, varSpec, (char*)"posVal");
    MmsValue const* transInd
        = MmsValue_getSubElement (element, varSpec, (char*)"transInd");

    if (!posVal || !transInd)
    {
        Iec61850Utility::log_error ("Missing components in %s %s", elementName,
                                    objRef.c_str ());
        return false;
    }

    long value = MmsValue_toInt32 (posVal);
    bool transIndVal = MmsValue_getBoolean (transInd);
    long combinedValue = (value << 1) | (long)transIndVal;
    auto def = m_config->getExchangeDefinitionByObjRef (objRef);
    def->lastValue.intVal = (long)combinedValue;
    def->valueSet = true;

    datapoints.push_back (
        m_createDatapoint (label, objRef, combinedValue, quality, timestamp, true));
    return true;
}

bool
IEC61850Client::processAnalogType (
    std::vector<Datapoint*>& datapoints, const std::string& label,
    const std::string& objRef, MmsValue* mmsvalue,
    MmsVariableSpecification* varSpec, Quality quality, uint64_t timestamp,
    const std::string& attribute, const char* elementName)
{
    /* Deep attribute path, e.g. a three-phase WYE/CMV point "phsA.cVal.mag.f"
     * or "cVal.mag.f". The code below only looks one level into the struct
     * (first path component, then "f"/"i" directly under it), so these points
     * were dropped on every report/poll with "No analog value found" /
     * "No mag found" (R112 MMXU1.A / MMXU1.PhV). Walk the full path through the
     * value and its type spec together down to the numeric leaf. If the path
     * cannot be resolved against what was received (e.g. the report delivered a
     * sub-object that already starts below the first component) retry from each
     * deeper component; if it still does not reach a leaf, fall through to the
     * existing logic unchanged so every shape that worked before still does. */
    if (!attribute.empty () && MmsValue_getType (mmsvalue) == MMS_STRUCTURE)
    {
        std::vector<std::string> segs;
        size_t from = 0;
        for (size_t dot; (dot = attribute.find ('.', from)) != std::string::npos;
             from = dot + 1)
            segs.push_back (attribute.substr (from, dot - from));
        segs.push_back (attribute.substr (from));

        if (segs.size () >= 3)
        {
            for (size_t start = 0; start + 1 < segs.size (); start++)
            {
                MmsValue* cur = mmsvalue;
                MmsVariableSpecification* curSpec = varSpec;
                for (size_t j = start; j < segs.size (); j++)
                {
                    if (!cur || !curSpec || MmsValue_getType (cur) != MMS_STRUCTURE)
                    {
                        cur = nullptr;
                        break;
                    }
                    MmsValue* next = MmsValue_getSubElement (
                        cur, curSpec, (char*)segs[j].c_str ());
                    MmsVariableSpecification* nextSpec
                        = MmsVariableSpecification_getChildSpecificationByName (
                            curSpec, segs[j].c_str (), nullptr);
                    if (!next || !nextSpec)
                    {
                        cur = nullptr;
                        break;
                    }
                    cur = next;
                    curSpec = nextSpec;
                }
                if (!cur)
                    continue;

                MmsType leafType = MmsValue_getType (cur);
                auto leafDef = m_config->getExchangeDefinitionByObjRef (objRef);
                if (leafType == MMS_FLOAT)
                {
                    double value = MmsValue_toFloat (cur);
                    if (leafDef)
                    {
                        leafDef->lastValue.floatVal = value;
                        leafDef->valueSet = true;
                    }
                    datapoints.push_back (m_createDatapoint (
                        label, objRef, value, quality, timestamp, true));
                    return true;
                }
                if (leafType == MMS_INTEGER || leafType == MMS_UNSIGNED)
                {
                    long value = MmsValue_toInt32 (cur);
                    if (leafDef)
                    {
                        leafDef->hasIntValue = true;
                        leafDef->lastValue.intVal = value;
                        leafDef->valueSet = true;
                    }
                    datapoints.push_back (m_createDatapoint (
                        label, objRef, value, quality, timestamp, true));
                    return true;
                }
            }
        }
    }

    /* The configured attribute decides which element of the CDC struct is
     * the value: MV "instMag.f" must read instMag, not the default "mag".
     * A whole-DO dataset member (e.g. "MMXU1.TotPF[MX]") delivers both, and
     * looking up the default first returned mag under the instMag point
     * (SIT-LT-254 IEDScout R112: TotPF showed mag 0.9 while instMag was 0;
     * changing instMag never moved the RDSS value). Prefer the attribute's
     * own first component when the struct has it; else the default. */
    MmsValue* element = nullptr;
    std::string elementNameUsed = elementName;
    if (!attribute.empty () && MmsValue_getType (mmsvalue) == MMS_STRUCTURE)
    {
        std::string first = attribute.substr (0, attribute.find ('.'));
        if (first != elementName)
        {
            element = MmsValue_getSubElement (mmsvalue, varSpec, (char*)first.c_str ());
            if (element)
                elementNameUsed = first;
        }
    }
    if (!element)
        element = MmsValue_getSubElement (mmsvalue, varSpec, (char*)elementName);
    bool elementIsLeafValue = false;
    if (!element)
    {
        /* `attribute` can be a compound path like "mag.f" when the
         * dataset's FCDA points directly at that leaf (daName="mag.f",
         * not just "mag") - in that case the report delivers the raw
         * scalar value already, not a struct containing "mag", so
         * MmsValue_getSubElement above never finds it. The old exact
         * "attribute == elementName" check only covered the single-level
         * case (e.g. "stVal"); extend it to also accept elementName as a
         * *prefix* of a deeper attribute path. */
        std::string prefix = std::string (elementName) + ".";
        if (attribute == elementName)
        {
            element = mmsvalue;
        }
        else if (attribute.rfind (prefix, 0) == 0)
        {
            element = mmsvalue;
            elementIsLeafValue = true;
        }
        else if (MmsValue_getType (mmsvalue) == MMS_FLOAT
                 || MmsValue_getType (mmsvalue) == MMS_INTEGER
                 || MmsValue_getType (mmsvalue) == MMS_UNSIGNED)
        {
            /* The report delivered the leaf scalar itself (a DA-level FCDA
             * such as "MMXU1.TotW.instMag.f[MX]") - same rule as
             * processBooleanType: a non-structured value can only be the
             * leaf, whatever attribute name was configured. */
            element = mmsvalue;
            elementIsLeafValue = true;
        }
        else if (!attribute.empty ())
        {
            /* The configured attribute names a different element of the
             * CDC than the default one - e.g. MV "instMag.f" (GE P14D
             * FDR1_BCU) instead of "mag.f". Use its first component. */
            std::string first = attribute.substr (0, attribute.find ('.'));
            element = MmsValue_getSubElement (mmsvalue, varSpec, (char*)first.c_str ());
            if (element)
                elementNameUsed = first;
        }
        if (!element)
        {
            Iec61850Utility::log_error ("No %s found %s", elementName,
                                        objRef.c_str ());
            return false;
        }
    }

    auto def = m_config->getExchangeDefinitionByObjRef (objRef);

    if (elementIsLeafValue)
    {
        /* mmsvalue IS the final scalar already (e.g. the plain float
         * behind "mag.f") - there is no further struct to navigate. */
        double value = MmsValue_getType (element) == MMS_FLOAT
                           ? MmsValue_toFloat (element)
                           : (double) MmsValue_toInt32 (element);
        def->lastValue.floatVal = value;
        def->valueSet = true;

        datapoints.push_back (
            m_createDatapoint (label, objRef, value, quality, timestamp, true));
        return true;
    }

    varSpec = MmsVariableSpecification_getChildSpecificationByName (
        varSpec, elementNameUsed.c_str (), nullptr);
    MmsValue* f = MmsValue_getSubElement (element, varSpec, (char*)"f");

    if (f)
    {
        double value = MmsValue_toFloat (f);
        def->lastValue.floatVal = value;
        def->valueSet = true;

        datapoints.push_back (
            m_createDatapoint (label, objRef, value, quality, timestamp, true));
        return true;
    }

    MmsValue* i = MmsValue_getSubElement (element, varSpec, (char*)"i");
    if (i)
    {
        long value = MmsValue_toInt32 (i);
        def->hasIntValue = true;
        def->lastValue.intVal = value;
        def->valueSet = true;

        datapoints.push_back (
            m_createDatapoint (label, objRef, value, quality, timestamp, true));
        return true;
    }

    /* The configured attribute can name an enumerated/integer leaf of the CDC
     * directly - e.g. MSQI "SeqV.seqT" / "SeqA.seqT" (enum: pos-neg-zero /
     * dir-quad-zero) - so `element` is already the scalar and has no "f" or
     * "i" child to find. These points were logged on every report as "No
     * analog value found" (tens of thousands of lines per half hour on a BCU
     * relay) and never stored. Reached only where this function used to give
     * up, so every shape that decoded before is untouched. */
    {
        MmsType leafType = MmsValue_getType (element);
        if (leafType == MMS_INTEGER || leafType == MMS_UNSIGNED)
        {
            long value = MmsValue_toInt32 (element);
            def->hasIntValue = true;
            def->lastValue.intVal = value;
            def->valueSet = true;

            datapoints.push_back (
                m_createDatapoint (label, objRef, value, quality, timestamp, true));
            return true;
        }
    }

    Iec61850Utility::log_error ("No analog value found %s", objRef.c_str ());
    return false;
}

bool
IEC61850Client::processIntegerType (
    std::vector<Datapoint*>& datapoints, const std::string& label,
    const std::string& objRef, MmsValue* mmsvalue,
    MmsVariableSpecification* varSpec, Quality quality, uint64_t timestamp,
    const std::string& attribute, const char* elementName)
{
    MmsValue const* element
        = MmsValue_getSubElement (mmsvalue, varSpec, (char*)elementName);
    if (!element)
    {
        if (attribute == elementName)
        {
            element = mmsvalue;
        }
        else
        {
            Iec61850Utility::log_error ("No %s found %s", elementName,
                                        objRef.c_str ());
            return false;
        }
    }
    /* A DPS/DPC stVal (Dbpos) is sent over MMS as a 2-bit BIT STRING
     * (IEC 61850-8-1), not an INTEGER - MmsValue_toInt32 only decodes
     * INTEGER/UNSIGNED and returns 0 for a bit-string, so every breaker
     * position read as 0 (intermediate). Decode it to 0..3
     * (00 intermediate, 01 off, 10 on, 11 bad). */
    long value;
    if (!m_decodeStatusValue (element, objRef, value))
        return false;
    auto def = m_config->getExchangeDefinitionByObjRef (objRef);

    def->lastValue.intVal = (long) value;
    def->valueSet = true;

    datapoints.push_back (
        m_createDatapoint (label, objRef, value, quality, timestamp,true));
    return true;
}

template <class T>
Datapoint*
IEC61850Client::m_createDatapoint (const std::string& label,
                                   const std::string& objRef, T value,
                                   Quality quality, uint64_t timestamp, bool hasValue)
{
    auto def = m_config->getExchangeDefinitionByLabel (label);

    Datapoint* pivotDp = createDp ("PIVOT");

    auto root = (PIVOTROOT)getRootFromCDC (def->cdcType);

    Datapoint* rootDp = addElement (pivotDp, rootToStrMap.at (root));
    addElementWithValue (rootDp, "ComingFrom", (std::string) "iec61850");
    addElementWithValue (rootDp, "Identifier", (std::string)def->label);
    Datapoint* cdcDp = addElement (rootDp, cdcToStrMap.at (def->cdcType));

    if(hasValue){
        addValueDp (cdcDp, def->cdcType, value);
    }
    addQualityDp (cdcDp, quality);
    addTimestampDp (cdcDp, timestamp);

    return pivotDp;
}

void
IEC61850Client::addQualityDp (Datapoint* cdcDp, Quality quality) const
{
    Datapoint* qualityDp = addElement (cdcDp, "q");
    addElementWithValue (qualityDp, "test",
                         (long)Quality_isFlagSet (&quality, QUALITY_TEST));

    Validity val = Quality_getValidity (&quality);
    if (val == QUALITY_VALIDITY_GOOD)
    {
        addElementWithValue (qualityDp, "Validity", (std::string) "good");
    }
    else if (val == QUALITY_VALIDITY_INVALID)
    {
        addElementWithValue (qualityDp, "Validity", (std::string) "invalid");
    }
    else if (val == QUALITY_VALIDITY_RESERVED)
    {
        addElementWithValue (qualityDp, "Validity", (std::string) "reserved");
    }
    else if (val == QUALITY_VALIDITY_QUESTIONABLE)
    {
        addElementWithValue (qualityDp, "Validity",
                             (std::string) "questionable");
    }

    Datapoint* detailQualityDp = addElement (qualityDp, "DetailQuality");

    if (Quality_isFlagSet (&quality, QUALITY_DETAIL_OVERFLOW))
    {
        addElementWithValue (detailQualityDp, "overflow", (long)true);
    }
    if (Quality_isFlagSet (&quality, QUALITY_DETAIL_OLD_DATA))
    {
        addElementWithValue (detailQualityDp, "oldData", (long)true);
    }
    if (Quality_isFlagSet (&quality, QUALITY_DETAIL_OUT_OF_RANGE))
    {
        addElementWithValue (detailQualityDp, "outOfRange", (long)true);
    }

    if (Quality_isFlagSet (&quality, QUALITY_OPERATOR_BLOCKED))
    {
        addElementWithValue (qualityDp, "operatorBlocked", (long)true);
    }

    if (Quality_isFlagSet (&quality, QUALITY_SOURCE_SUBSTITUTED))
    {
        addElementWithValue (qualityDp, "Source", (std::string) "substituted");
    }
}

void
IEC61850Client::addTimestampDp (Datapoint* cdcDp, uint64_t timestampMs) const
{
    std::unique_ptr<PivotTimestamp> ts (new PivotTimestamp (timestampMs));
    Datapoint* tsDp = addElement (cdcDp, "t");
    addElementWithValue (tsDp, "SecondSinceEpoch",
                         (long)ts->SecondSinceEpoch ());
    addElementWithValue (tsDp, "FractionOfSecond",
                         (long)ts->FractionOfSecond ());
}

template <class T>
void
IEC61850Client::addValueDp (Datapoint* cdcDp, CDCTYPE type, T value) const
{
    switch (type)
    {
    case SPC:
    case INC:
    case ENS:
    case INS:
    case SPS: {
        addElementWithValue (cdcDp, "stVal", (long)value);
        break;
    }
    case DPC:
    case DPS: {
        auto valueInt = (long)value;
        std::string stVal;
        if (valueInt == 0)
            stVal = "intermediate-state";
        else if (valueInt == 1)
            stVal = "off";
        else if (valueInt == 2)
            stVal = "on";
        else if (valueInt == 3)
            stVal = "bad-state";
        addElementWithValue (cdcDp, "stVal", (std::string)stVal);
        break;
    }
    case APC:
    case MV: {
        Datapoint* magDp = addElement (cdcDp, type == MV ? "mag" : "mxVal");
        if (std::is_same<T, double>::value)
        {
            addElementWithValue (magDp, "f", (double)value);
        }
        else if (std::is_same<T, long>::value)
        {
            addElementWithValue (magDp, "i", (long)value);
        }
        else
        {
            Iec61850Utility::log_error ("Invalid mag data type");
        }
        break;
    }
    case BSC: {
        Datapoint* valWtrDp = addElement (cdcDp, "valWtr");
        addElementWithValue (valWtrDp, "posVal", (long)value >> 1);
        addElementWithValue (valWtrDp, "transInd", (long)value & 1);
        break;
    }
    default: {
        Iec61850Utility::log_error ("Invalid cdcType %d", type);
        break;
    }
    }
}

bool
IEC61850Client::triggerGI ()
{
    std::lock_guard<std::mutex> lock (m_activeConnectionMtx);

    if (m_active_connection == nullptr)
    {
        Iec61850Utility::log_warn ("GI requested but there is no active IED connection");
        return false;
    }

    int accepted = m_active_connection->triggerGI ();
    Iec61850Utility::log_info ("GI accepted by %d report control block(s)", accepted);
    return accepted > 0;
}

bool
IEC61850Client::handleOperation (Datapoint* operation)
{

    Datapoint* identifierDp = getChild (operation, "Identifier");

    if (!identifierDp
        || identifierDp->getData ().getType () != DatapointValue::T_STRING)
    {
        Iec61850Utility::log_warn ("Operation has no identifier");
        return false;
    }

    std::string id = getValueStr (identifierDp);

    const std::shared_ptr<DataExchangeDefinition> def
        = m_config->getExchangeDefinitionByPivotId (id);

    if (!def)
    {
        Iec61850Utility::log_warn (
            "No exchange definition found for pivot id %s", id.c_str ());
        return false;
    }

    std::string label = def->label;

    std::string objRef = def->objRef;

    Datapoint* cdcDp = getCdc (operation);

    if (!cdcDp)
    {
        Iec61850Utility::log_error ("Operation has no cdc");
        return false;
    }

    Datapoint* valueDp;

    if (cdcDp->getName () == "AsgTyp")
    {
        Datapoint* magDp = getChild (cdcDp, "setMag");
        if (!magDp)
        {
            Iec61850Utility::log_error ("ASG operation has no setMag");
            return false;
        }
        valueDp = getChild (magDp, "f");
    }
    else if (cdcDp->getName () == "IngTyp" || cdcDp->getName () == "SpgTyp")
    {
        valueDp = getChild (cdcDp, "setVal");
    }
    else
    {
        valueDp = getChild (cdcDp, "ctlVal");
    }

    if (!valueDp)
    {
        Iec61850Utility::log_error ("Operation has no value");
        return false;
    }

    bool res;

    DatapointValue value = valueDp->getData ();

    if (cdcDp->getName () == "IngTyp" || cdcDp->getName () == "SpgTyp"
        || cdcDp->getName () == "AsgTyp")
    {
        res = m_active_connection->writeValue (operation, objRef, value,
                                               cdcMap.at (cdcDp->getName ()));
    }
    else
    {
        /* Register before operating: operate() now waits for the IED and
         * sends the acknowledgement (with the IED's result) itself. */
        auto previous = m_outstandingCommands.find (label);
        if (previous != m_outstandingCommands.end ())
        {
            delete previous->second;
            m_outstandingCommands.erase (previous);
        }
        m_outstandingCommands[label] = operation;

        /* Optional control parameters in the command, next to ctlVal:
         * orCat, orIdent, interlockCheck, synchroCheck, test. */
        IEC61850ClientConnection::ControlParams cp;
        if (Datapoint* d = getOptionalChild (cdcDp, "orCat"))
        {
            cp.hasOrigin = true;
            cp.orCat = (int)getValueInt (d);
            if (Datapoint* id = getOptionalChild (cdcDp, "orIdent"))
                cp.orIdent = getValueStr (id);
        }
        if (Datapoint* d = getOptionalChild (cdcDp, "interlockCheck"))
        {
            cp.hasInterlockCheck = true;
            cp.interlockCheck = getValueInt (d) > 0;
        }
        if (Datapoint* d = getOptionalChild (cdcDp, "synchroCheck"))
        {
            cp.hasSynchroCheck = true;
            cp.synchroCheck = getValueInt (d) > 0;
        }
        if (Datapoint* d = getOptionalChild (cdcDp, "test"))
        {
            cp.hasTest = true;
            cp.test = getValueInt (d) > 0;
        }
        res = m_active_connection->operate (objRef, value, &cp);

        /* Rejected before reaching the IED (no control object, bad value
         * type): no acknowledgement was sent yet, so send a negative one. */
        if (!res
            && m_outstandingCommands.find (label)
                   != m_outstandingCommands.end ())
        {
            sendCommandAck (label, CONTROL_MODEL_DIRECT_NORMAL, false, false,
                            "NOT_SENT_TO_IED", 0);
        }
    }

    return res;
}

void
IEC61850Client::sendCommandAck (const std::string& label, ControlModel mode,
                                bool terminated, bool ok,
                                const std::string& result, int addCause)
{
    if (m_outstandingCommands.empty ())
    {
        Iec61850Utility::log_error ("No outstanding commands");
        return;
    }

    auto it = m_outstandingCommands.find (label);
    if (it == m_outstandingCommands.end ())
    {
        Iec61850Utility::log_error (
            "No outstanding command with label %s found", label.c_str ());
        return;
    }

    Datapoint* pivotRoot = createDp ("PIVOT");
    Datapoint* command
        = addElementWithValue (pivotRoot, "GTIC", it->second->getData ());
    int cot = terminated ? 10 : 7;
    Datapoint* causeDp = nullptr;
    causeDp = getChild (command, "Cause");
    if (causeDp)
    {
        Datapoint* stVal = getChild (causeDp, "stVal");
        if (!stVal)
        {
            Iec61850Utility::log_error ("Cause dp has no stVal");
            delete pivotRoot;
            return;
        }
        stVal->getData ().setValue ((long)cot);
    }
    else
    {
        causeDp = addElement (command, "Cause");
        addElementWithValue (causeDp, "stVal", (long)cot);
    }

    /* The IED's real answer, so the caller (RDSS) can tell "operated by
     * the relay" from "rejected by the relay" and show why. */
    Datapoint* resultDp = addElement (command, "CtlResult");
    addElementWithValue (resultDp, "ok", (long)(ok ? 1 : 0));
    addElementWithValue (resultDp, "result", result);
    addElementWithValue (resultDp, "addCause", (long)addCause);

    std::vector<Datapoint*> datapoints;
    std::vector<std::string> labels;
    labels.push_back (label);
    datapoints.push_back (pivotRoot);
    sendData (datapoints, labels);

    if (!ok || terminated
        || (!terminated
            && (mode == CONTROL_MODEL_SBO_NORMAL
                || mode == CONTROL_MODEL_DIRECT_NORMAL)))
    {
        delete m_outstandingCommands[label];
        m_outstandingCommands.erase (label);
    }
}
