#include <algorithm>
#include <arpa/inet.h>
#include <iec61850.hpp>
#include <iec61850_client_config.hpp>
#include <regex>
#include <vector>
#include <netdb.h>

#define JSON_PROTOCOL_STACK "protocol_stack"
#define JSON_TRANSPORT_LAYER "transport_layer"
#define JSON_APPLICATION_LAYER "application_layer"
#define JSON_DATASETS "datasets"
#define JSON_CONNECTIONS "connections"
#define JSON_IP "ip_addr"
#define JSON_PORT "port"
#define JSON_TLS "tls"
#define JSON_DATASET_REF "dataset_ref"
#define JSON_DATASET_ENTRIES "entries"
#define JSON_POLLING_INTERVAL "polling_interval"
#define JSON_REPORT_SUBSCRIPTIONS "report_subscriptions"
#define JSON_RCB_REF "rcb_ref"
#define JSON_TRGOPS "trgops"

#define JSON_EXCHANGED_DATA "exchanged_data"
#define JSON_DATAPOINTS "datapoints"
#define JSON_PROTOCOLS "protocols"
#define JSON_LABEL "label"
#define JSON_PIVOT_ID "pivot_id"

#define PROTOCOL_IEC61850 "iec61850"
#define JSON_PROT_NAME "name"
#define JSON_PROT_OBJ_REF "objref"
#define JSON_PROT_CDC "cdc"

using namespace rapidjson;

static const std::unordered_map<std::string, int> trgOptions
    = { { "dchg", TRG_OPT_DATA_CHANGED },
        { "qchg", TRG_OPT_QUALITY_CHANGED },
        { "dupd", TRG_OPT_DATA_UPDATE },
        { "period", TRG_OPT_INTEGRITY },
        { "gi", TRG_OPT_GI } };

static const std::unordered_map<std::string, CDCTYPE> cdcMap
    = { { "SpsTyp", SPS }, { "DpsTyp", DPS }, { "BscTyp", BSC },
        { "MvTyp", MV },   { "SpcTyp", SPC }, { "DpcTyp", DPC },
        { "ApcTyp", APC }, { "IncTyp", INC }, { "InsTyp", INS },
        { "SpgTyp", SPG }, { "EnsTyp", ENS }, { "AsgTyp", ASG },
        { "IngTyp", ING } };

int
IEC61850ClientConfig::getCdcTypeFromString (const std::string& cdc)
{
    auto it = cdcMap.find (cdc);
    if (it != cdcMap.end ())
    {
        return it->second;
    }
    return -1; // LCOV_EXCL_LINE
}

std::shared_ptr<DataExchangeDefinition>
IEC61850ClientConfig::getExchangeDefinitionByLabel (const std::string& label)
{
    auto it = m_exchangeDefinitions.find (label);
    if (it != m_exchangeDefinitions.end ())
    {
        return it->second;
    }
    return nullptr;
}

std::shared_ptr<DataExchangeDefinition>
IEC61850ClientConfig::getExchangeDefinitionByPivotId (
    const std::string& pivotId)
{
    auto it = m_exchangeDefinitionsPivotId.find (pivotId);
    if (it != m_exchangeDefinitionsPivotId.end ())
    {
        return it->second;
    }
    return nullptr;
}

bool
IEC61850ClientConfig::isValidHostName(const std::string& addrStr)
{
    struct sockaddr_in sa;
    int result = inet_pton(AF_INET, addrStr.c_str(), &(sa.sin_addr));
    if (result == 1) {
        return true;
    }

    // Check if it's a valid IPv6 address
    struct sockaddr_in6 sa6;
    result = inet_pton(AF_INET6, addrStr.c_str(), &(sa6.sin6_addr));
    if (result == 1) {
        return true;
    }

    // If basic syntax validation passes, try to resolve the domain name
    struct hostent* host_entry = gethostbyname(addrStr.c_str());
    if (host_entry != nullptr) {
        // Successfully resolved the domain name
        return true;
    }

    return false; // Invalid hostname or IP address
}

void
IEC61850ClientConfig::deleteExchangeDefinitions ()
{
    m_exchangeDefinitions.clear ();
    m_exchangeDefinitionsObjRef.clear ();
    m_exchangeDefinitionsPivotId.clear ();
    m_polledDatapoints.clear ();
}

IEC61850ClientConfig::~IEC61850ClientConfig ()
{
    deleteExchangeDefinitions ();
}

void
IEC61850ClientConfig::importProtocolConfig (const std::string& protocolConfig)
{
    std::string beforeLog = Iec61850Utility::PluginName + " - IEC61850ClientConfig::importProtocolConfig -";

    m_protocolConfigComplete = false;

    Document document;

    if (document.Parse (protocolConfig.c_str ()).HasParseError ())
    {
        Iec61850Utility::log_fatal ("Parsing error in protocol configuration");
        return;
    }

    if (!document.IsObject ())
    {
        return; // LCOV_EXCL_LINE
    }

    if (!document.HasMember (JSON_PROTOCOL_STACK)
        || !document[JSON_PROTOCOL_STACK].IsObject ())
    {
        return;
    }

    const Value& protocolStack = document[JSON_PROTOCOL_STACK];

    if (!protocolStack.HasMember (JSON_TRANSPORT_LAYER)
        || !protocolStack[JSON_TRANSPORT_LAYER].IsObject ())
    {
        Iec61850Utility::log_fatal (
            "transport layer configuration is missing");
        return;
    }

    const Value& transportLayer = protocolStack[JSON_TRANSPORT_LAYER];

    if (!transportLayer.HasMember (JSON_CONNECTIONS)
        || !transportLayer[JSON_CONNECTIONS].IsArray ())
    {
        Iec61850Utility::log_fatal ("no connections are configured");
        return;
    }

    const Value& connections = transportLayer[JSON_CONNECTIONS];

    for (const Value& connection : connections.GetArray ())
    {
        if (connection.HasMember (JSON_IP) && connection[JSON_IP].IsString ())
        {
            std::string srvIp = connection[JSON_IP].GetString ();
            if (!isValidHostName (srvIp))
            {
                Iec61850Utility::log_error("%s srv_ip %s is not a valid IP address -> ignore", beforeLog.c_str(), srvIp.c_str());
                continue;
            }
            if (connection.HasMember (JSON_PORT)
                && connection[JSON_PORT].IsInt ())
            {
                int portVal = connection[JSON_PORT].GetInt ();
                if (portVal <= 0 || portVal >= 65636)
                {
                    Iec61850Utility::log_error ("Invalid port %d", portVal);
                    continue;
                }
            }

            auto group = std::make_shared<RedGroup> ();

            group->ipAddr = connection[JSON_IP].GetString ();
            group->tcpPort = connection[JSON_PORT].GetInt ();
            group->tls = false;

            if (connection.HasMember ("osi"))
            {
                importJsonConnectionOsiConfig (connection["osi"], *group);
            }

            if (connection.HasMember ("tls"))
            {
                if (connection["tls"].IsBool ())
                {
                    group->tls = (connection["tls"].GetBool ());
                }
                else
                {
                    printf (
                        "connection.tls has invalid type -> not using TLS\n");
                    Iec61850Utility::log_warn (
                        "connection.tls has invalid type -> not using TLS");
                }
            }

            m_connections.push_back (group);
        }
    }

    if (transportLayer.HasMember ("backupTimeout")
        && transportLayer["backupTimeout"].IsInt ())
    {
        m_backupConnectionTimeout = transportLayer["backupTimeout"].GetInt ();
    }

    if (!protocolStack.HasMember (JSON_APPLICATION_LAYER)
        || !protocolStack[JSON_APPLICATION_LAYER].IsObject ())
    {
        Iec61850Utility::log_fatal (
            "transport layer configuration is missing");
        return;
    }

    const Value& applicationLayer = protocolStack[JSON_APPLICATION_LAYER];

    if (applicationLayer.HasMember (JSON_POLLING_INTERVAL))
    {
        if (!applicationLayer[JSON_POLLING_INTERVAL].IsInt ())
        {
            Iec61850Utility::log_error (
                "polling_interval has invalid data type");
            return;
        }
        int intVal = applicationLayer[JSON_POLLING_INTERVAL].GetInt ();
        if (intVal < 0)
        {
            Iec61850Utility::log_error ("polling_interval must be positive");
            return;
        }
        pollingInterval = intVal;
    }

    if (applicationLayer.HasMember (JSON_DATASETS)
        && applicationLayer[JSON_DATASETS].IsArray ())
    {
        for (const auto& datasetVal :
             applicationLayer[JSON_DATASETS].GetArray ())
        {
            if (!datasetVal.IsObject ()
                || !datasetVal.HasMember (JSON_DATASET_REF)
                || !datasetVal[JSON_DATASET_REF].IsString ())
                continue;

            std::string datasetRef = datasetVal[JSON_DATASET_REF].GetString ();
            auto dataset = std::make_shared<Dataset> ();
            dataset->datasetRef = datasetRef;
            if (datasetVal.HasMember (JSON_DATASET_ENTRIES)
                && datasetVal[JSON_DATASET_ENTRIES].IsArray ())
            {
                for (const auto& entryVal :
                     datasetVal[JSON_DATASET_ENTRIES].GetArray ())
                {
                    if (entryVal.IsString ())
                    {
                        std::string objref = entryVal.GetString ();
                        Iec61850Utility::log_debug (
                            "Add entry %s to dataset %s", objref.c_str (),
                            datasetRef.c_str ());
                        dataset->entries.push_back (objref);
                    }
                }
            }
            if (datasetVal.HasMember ("dynamic")
                && datasetVal["dynamic"].IsBool ())
            {
                dataset->dynamic = datasetVal["dynamic"].GetBool ();
            }
            else
            {
                Iec61850Utility::log_warn (
                    "Dataset %s has no dynamic value -> defaulting to static",
                    dataset->datasetRef.c_str ());
                dataset->dynamic = false;
            }
            m_datasets.insert ({ datasetRef, dataset });
        }
    }

    if (applicationLayer.HasMember (JSON_REPORT_SUBSCRIPTIONS)
        && applicationLayer[JSON_REPORT_SUBSCRIPTIONS].IsArray ())
    {
        for (const auto& reportVal :
             applicationLayer[JSON_REPORT_SUBSCRIPTIONS].GetArray ())
        {
            if (!reportVal.IsObject ())
                continue;
            auto report = std::make_shared<ReportSubscription> ();

            if (reportVal.HasMember (JSON_RCB_REF)
                && reportVal[JSON_RCB_REF].IsString ())
            {
                report->rcbRef = reportVal[JSON_RCB_REF].GetString ();
            }
            else
            {
                Iec61850Utility::log_error("Report subscription has no RCB ref , skipping");
                continue;
            }

            if (reportVal.HasMember (JSON_DATASET_REF)
                && reportVal[JSON_DATASET_REF].IsString ())
            {
                report->datasetRef = reportVal[JSON_DATASET_REF].GetString ();
            }
            else
            {
                Iec61850Utility::log_error("Report subscription %s has no Dataset ref , skipping", report->rcbRef.c_str());
                continue;
            }

            if (reportVal.HasMember (JSON_TRGOPS)
                && reportVal[JSON_TRGOPS].IsArray ())
            {
                for (const auto& trgopVal : reportVal[JSON_TRGOPS].GetArray ())
                {
                    if (trgopVal.IsString ())
                    {
                        auto it = trgOptions.find (trgopVal.GetString ());
                        if (it == trgOptions.end ())
                            continue; // LCOV_EXCL_LINE
                        report->trgops |= it->second;
                    }
                }
            }
            else
            {
                report->trgops = -1;
            }

            if (reportVal.HasMember ("buftm") && reportVal["buftm"].IsInt ())
            {
                report->buftm = reportVal["buftm"].GetInt ();
            }
            else
            {
                report->buftm = -1;
            }

            if (reportVal.HasMember ("intgpd") && reportVal["intgpd"].IsInt ())
            {
                report->intgpd = reportVal["intgpd"].GetInt ();
            }
            else
            {
                report->intgpd = -1;
            }

            if (reportVal.HasMember ("gi") && reportVal["gi"].IsBool ())
            {
                report->gi = reportVal["gi"].GetBool ();
            }
            else
            {
                Iec61850Utility::log_warn (
                    "Report %s has no gi value, defaulting to disabled",
                    report->rcbRef.c_str ());
                report->gi = false;
            }

            m_reportSubscriptions.insert (
                { report->rcbRef, std::move (report) });
        }
    }

    /* Members of a subscribed dataset come by report, so they leave the
     * poll list; every other configured point keeps being polled. (The old
     * step truncated each entry to its DO reference and erased that key,
     * but the poll list is keyed by the full DA reference, so it never
     * removed anything and RCB mode polled every point as well.) */
    for (const auto& sub : m_reportSubscriptions)
    {
        size_t n = setDatasetMembersPolled (sub.second->datasetRef, false);
        Iec61850Utility::log_info ("%zu points of %s come by report (%s), not polled",
                                   n, sub.second->datasetRef.c_str (),
                                   sub.second->rcbRef.c_str ());
    }
    Iec61850Utility::log_info ("%zu points polled (not in any subscribed dataset)",
                               m_polledDatapoints.size ());

    m_protocolConfigComplete = true;
}

/* Control CDCs (same range as isCommandCdcType in iec61850_client.cpp). */
static bool
isCommandType (CDCTYPE type)
{
    return type >= SPC && type < SPG;
}

size_t
IEC61850ClientConfig::setDatasetMembersPolled (const std::string& datasetRef,
                                               bool polled)
{
    auto ds = m_datasets.find (datasetRef);
    if (ds == m_datasets.end ())
        return 0;

    size_t changed = 0;
    for (const std::string& entry : ds->second->entries)
    {
        /* An entry is a DA ("LD/LN.DO.DA") or a whole DO ("LD/LN.DO"),
         * possibly with an "[FC]" suffix. It covers the configured point
         * with that exact reference and every point below it. */
        std::string ref = entry.substr (0, entry.find ('['));
        const std::string prefix = ref + ".";
        for (const auto& item : m_exchangeDefinitions)
        {
            const auto& def = item.second;
            if (def->objRef != ref
                && def->objRef.compare (0, prefix.size (), prefix) != 0)
                continue;
            if (polled)
            {
                if (!isCommandType (def->cdcType))
                    changed += m_polledDatapoints.insert ({ def->objRef, def }).second ? 1 : 0;
            }
            else
                changed += m_polledDatapoints.erase (def->objRef);
        }
    }
    return changed;
}

void
IEC61850ClientConfig::importJsonConnectionOsiConfig (
    const rapidjson::Value& connOsiConfig, RedGroup& iedConnectionParam)
{
    // Preconditions
    if (!connOsiConfig.IsObject ())
    {
        throw ConfigurationException ("'OSI' section is not valid");
    }

    OsiParameters* osiParams = &iedConnectionParam.osiParameters;

    // AE qualifiers
    if (connOsiConfig.HasMember ("local_ae_qualifier"))
    {
        if (!connOsiConfig["local_ae_qualifier"].IsInt ())
        {
            throw ConfigurationException (
                "bad format for 'local_ae_qualifier'");
        }

        osiParams->localAeQualifier
            = connOsiConfig["local_ae_qualifier"].GetInt ();
    }

    if (connOsiConfig.HasMember ("remote_ae_qualifier"))
    {
        if (!connOsiConfig["remote_ae_qualifier"].IsInt ())
        {
            throw ConfigurationException (
                "bad format for 'remote_ae_qualifier'");
        }

        osiParams->remoteAeQualifier
            = connOsiConfig["remote_ae_qualifier"].GetInt ();
    }

    // AP Title
    if (connOsiConfig.HasMember ("local_ap_title"))
    {
        if (!connOsiConfig["local_ap_title"].IsString ())
        {
            throw ConfigurationException ("bad format for 'local_ap_title'");
        }

        osiParams->localApTitle = connOsiConfig["local_ap_title"].GetString ();
        std::replace (osiParams->localApTitle.begin (),
                      osiParams->localApTitle.end (), ',', '.');

        // check 'localApTitle' contains digits and dot only
        std::string strToCheck = osiParams->localApTitle;
        strToCheck.erase (
            std::remove (strToCheck.begin (), strToCheck.end (), '.'),
            strToCheck.end ());

        if (!std::regex_match (strToCheck, std::regex ("[0-9]*")))
        {
            throw ConfigurationException ("'local_ap_title' is not valid");
        }
    }

    if (connOsiConfig.HasMember ("remote_ap_title"))
    {
        if (!connOsiConfig["remote_ap_title"].IsString ())
        {
            throw ConfigurationException ("bad format for 'remote_ap_title'");
        }

        osiParams->remoteApTitle
            = connOsiConfig["remote_ap_title"].GetString ();
        std::replace (osiParams->remoteApTitle.begin (),
                      osiParams->remoteApTitle.end (), ',', '.');
        // check 'remoteApTitle' contains digits and dot only
        std::string strToCheck = osiParams->remoteApTitle;
        strToCheck.erase (
            std::remove (strToCheck.begin (), strToCheck.end (), '.'),
            strToCheck.end ());

        if (!std::regex_match (strToCheck, std::regex ("[0-9]*")))
        {
            throw ConfigurationException ("'remote_ap_title' is not valid");
        }
    }

    // Selector
    importJsonConnectionOsiSelectors (connOsiConfig, osiParams);
    iedConnectionParam.isOsiParametersEnabled = true;
}

void
IEC61850ClientConfig::importJsonConnectionOsiSelectors (
    const rapidjson::Value& connOsiConfig, OsiParameters* osiParams)
{
    if (connOsiConfig.HasMember ("local_psel"))
    {
        if (!connOsiConfig["local_psel"].IsString ())
        {
            throw ConfigurationException ("bad format for 'local_psel'");
        }

        std::string inputOsiSelector
            = connOsiConfig["local_psel"].GetString ();
        osiParams->localPSelector.size
            = parseOsiPSelector (inputOsiSelector, &osiParams->localPSelector);
    }

    if (connOsiConfig.HasMember ("local_ssel"))
    {
        if (!connOsiConfig["local_ssel"].IsString ())
        {
            throw ConfigurationException ("bad format for 'local_ssel'");
        }

        std::string inputOsiSelector
            = connOsiConfig["local_ssel"].GetString ();
        osiParams->localSSelector.size
            = parseOsiSSelector (inputOsiSelector, &osiParams->localSSelector);
    }

    if (connOsiConfig.HasMember ("local_tsel"))
    {
        if (!connOsiConfig["local_tsel"].IsString ())
        {
            throw ConfigurationException ("bad format for 'local_tsel'");
        }

        std::string inputOsiSelector
            = connOsiConfig["local_tsel"].GetString ();
        osiParams->localTSelector.size
            = parseOsiTSelector (inputOsiSelector, &osiParams->localTSelector);
    }

    if (connOsiConfig.HasMember ("remote_psel"))
    {
        if (!connOsiConfig["remote_psel"].IsString ())
        {
            throw ConfigurationException ("bad format for 'remote_psel'");
        }

        std::string inputOsiSelector
            = connOsiConfig["remote_psel"].GetString ();
        osiParams->remotePSelector.size = parseOsiPSelector (
            inputOsiSelector, &osiParams->remotePSelector);
    }

    if (connOsiConfig.HasMember ("remote_ssel"))
    {
        if (!connOsiConfig["remote_ssel"].IsString ())
        {
            throw ConfigurationException ("bad format for 'remote_ssel'");
        }

        std::string inputOsiSelector
            = connOsiConfig["remote_ssel"].GetString ();
        osiParams->remoteSSelector.size = parseOsiSSelector (
            inputOsiSelector, &osiParams->remoteSSelector);
    }

    if (connOsiConfig.HasMember ("remote_tsel"))
    {
        if (!connOsiConfig["remote_tsel"].IsString ())
        {
            throw ConfigurationException ("bad format for 'remote_tsel'");
        }

        std::string inputOsiSelector
            = connOsiConfig["remote_tsel"].GetString ();
        osiParams->remoteTSelector.size = parseOsiTSelector (
            inputOsiSelector, &osiParams->remoteTSelector);
    }
}

OsiSelectorSize
IEC61850ClientConfig::parseOsiPSelector (std::string& inputOsiSelector,
                                         PSelector* pselector)
{
    return parseOsiSelector (inputOsiSelector, pselector->value, 16);
}

OsiSelectorSize
IEC61850ClientConfig::parseOsiSSelector (std::string& inputOsiSelector,
                                         SSelector* sselector)
{
    return parseOsiSelector (inputOsiSelector, sselector->value, 16);
}

OsiSelectorSize
IEC61850ClientConfig::parseOsiTSelector (std::string& inputOsiSelector,
                                         TSelector* tselector)
{
    return parseOsiSelector (inputOsiSelector, tselector->value, 4);
}

OsiSelectorSize
IEC61850ClientConfig::parseOsiSelector(std::string& inputOsiSelector, uint8_t* selectorValue, const uint8_t selectorSize)
{
    uint8_t i = 0;

    if (inputOsiSelector.find(',') == std::string::npos)
    {
        std::regex hexPattern("^([0-9a-fA-F]{2})+$");
        if(inputOsiSelector.substr(0, 2) == "0x") inputOsiSelector.erase(0, 2); 
        if(!std::regex_match(inputOsiSelector, hexPattern))
        {
            throw ConfigurationException("bad format for 'OSI Selector' (Expected hexadecimal string)");
        }

        if(inputOsiSelector.size()/2 > selectorSize)
        {
            throw ConfigurationException("bad format for 'OSI Selector' (too many bytes)");
        }

        std::istringstream hex_chars_stream(inputOsiSelector);
        uint8_t count = 0;

        char hex_chars[2];
     
        while (hex_chars_stream >> hex_chars[0] >> hex_chars[1])
        {
            char* endptr;
            selectorValue[count] = static_cast<uint8_t>(strtol(hex_chars, &endptr, 16));
            if (*endptr != 0)
            {
                throw ConfigurationException("bad format for 'OSI Selector' (not a byte)");
            }
            count++;
        }
        return count;
    }
    else
    {
        std::replace(inputOsiSelector.begin(), inputOsiSelector.end(), ',', ' '); 
        std::istringstream ss(inputOsiSelector);
        std::string token;

        while(std::getline(ss, token, ' ') && i < selectorSize)
        {
            if(token.substr(0, 2) == "0x") token.erase(0, 2); 
            
            std::regex hexPattern("^([0-9a-fA-F]{2})+$");
            if(!std::regex_match(token, hexPattern))
            {
                throw ConfigurationException("bad format for 'OSI Selector' (Expected hexadecimal string)");
            }

            selectorValue[i] = static_cast<uint8_t>(std::stoul(token, nullptr, 16));
            i++;
        }
        return i;
    }
}

void
IEC61850ClientConfig::importExchangeConfig (const std::string& exchangeConfig)
{
    m_exchangeConfigComplete = false;

    deleteExchangeDefinitions ();

    Document document;

    if (document.Parse (exchangeConfig.c_str ()).HasParseError ())
    {
        Iec61850Utility::log_fatal (
            "Parsing error in data exchange configuration");

        return;
    }

    if (!document.IsObject ())
    {
        Iec61850Utility::log_error ("NO DOCUMENT OBJECT FOR EXCHANGED DATA");
        return;
    }
    if (!document.HasMember (JSON_EXCHANGED_DATA)
        || !document[JSON_EXCHANGED_DATA].IsObject ())
    {
        Iec61850Utility::log_error ("EXCHANGED DATA NOT AN OBJECT");
        return;
    }

    const Value& exchangeData = document[JSON_EXCHANGED_DATA];

    if (!exchangeData.HasMember (JSON_DATAPOINTS)
        || !exchangeData[JSON_DATAPOINTS].IsArray ())
    {
        Iec61850Utility::log_error ("NO EXCHANGED DATA DATAPOINTS");
        return;
    }

    const Value& datapoints = exchangeData[JSON_DATAPOINTS];

    for (const Value& datapoint : datapoints.GetArray ())
    {
        if (!datapoint.IsObject ())
        {
            Iec61850Utility::log_error ("DATAPOINT NOT AN OBJECT");
            return;
        }

        if (!datapoint.HasMember (JSON_LABEL)
            || !datapoint[JSON_LABEL].IsString ())
        {
            Iec61850Utility::log_error ("DATAPOINT MISSING LABEL");
            return;
        }
        std::string label = datapoint[JSON_LABEL].GetString ();

        if (!datapoint.HasMember (JSON_PIVOT_ID)
            || !datapoint[JSON_PIVOT_ID].IsString ())
        {
            Iec61850Utility::log_error ("DATAPOINT MISSING PIVOT ID");
            return;
        }

        std::string pivot_id = datapoint[JSON_PIVOT_ID].GetString ();

        if (!datapoint.HasMember (JSON_PROTOCOLS)
            || !datapoint[JSON_PROTOCOLS].IsArray ())
        {
            Iec61850Utility::log_error ("DATAPOINT MISSING PROTOCOLS ARRAY");
            return;
        }
        for (const Value& protocol : datapoint[JSON_PROTOCOLS].GetArray ())
        {
            if (!protocol.HasMember (JSON_PROT_NAME)
                || !protocol[JSON_PROT_NAME].IsString ())
            {
                Iec61850Utility::log_error ("PROTOCOL MISSING NAME");
                return;
            }
            std::string protocolName = protocol[JSON_PROT_NAME].GetString ();

            if (protocolName != PROTOCOL_IEC61850)
            {
                continue;
            }
            if (!protocol.HasMember (JSON_PROT_OBJ_REF)
                || !protocol[JSON_PROT_OBJ_REF].IsString ())
            {
                Iec61850Utility::log_error (
                    "PROTOCOL HAS NO OBJECT REFERENCE");
                return;
            }
            if (!protocol.HasMember (JSON_PROT_CDC)
                || !protocol[JSON_PROT_CDC].IsString ())
            {
                Iec61850Utility::log_error ("PROTOCOL HAS NO CDC");
                return;
            }

            const std::string objRef
                = protocol[JSON_PROT_OBJ_REF].GetString ();
            const std::string typeIdStr = protocol[JSON_PROT_CDC].GetString ();

            Iec61850Utility::log_info ("  address: %s type: %s label: %s \n ",
                                       objRef.c_str (), typeIdStr.c_str (),
                                       label.c_str ());

            int typeId = getCdcTypeFromString (typeIdStr);

            if (typeId == -1)
            {
                Iec61850Utility::log_error ("Invalid CDC type, skip",
                                            typeIdStr.c_str ());
                continue;
            }

            auto cdcType = static_cast<CDCTYPE> (typeId);

            auto it = m_exchangeDefinitions.find (label);

            if (it != m_exchangeDefinitions.end ())
            {
                Iec61850Utility::log_warn ("DataExchangeDefinition with label "
                                           "%s already exists -> ignore",
                                           label.c_str ());
                continue;
            }

            auto def = std::make_shared<DataExchangeDefinition> ();

            def->objRef = objRef;
            def->cdcType = cdcType;
            def->label = label;
            def->id = pivot_id;

            if(def->cdcType == MV || def->cdcType == APC || def->cdcType == ASG){
                def->hasIntValue = false;
            }

            m_exchangeDefinitions.insert ({ label, def });
            m_exchangeDefinitionsPivotId.insert ({ pivot_id, def });
            m_exchangeDefinitionsObjRef.insert ({ objRef, def });
            /* A control point (SPC/DPC/APC/INC/BSC) is configured at DO
             * level for Select/Operate; its status comes from its own
             * status point (e.g. "...SPCSO1.stVal"), usually by report.
             * Polling it read that status a second time every interval
             * and the value was never used (dockerfactory FDR1_BCU
             * GGIO3.SPCSO120: polled and reported via dataset D3). */
            if (!isCommandType (def->cdcType))
                m_polledDatapoints.insert ({ objRef, def });

            /* Report processing (handleValue) truncates the incoming
             * reference to the DO level (e.g. "IED/LN.DO") before looking
             * it up here, but objRef as configured normally includes the
             * DA suffix (e.g. "IED/LN.DO.DA"). Without this alias, that
             * lookup always misses and every report silently gets
             * dropped ("No exchange definition found"). Index the same
             * definition under its DO-level truncation too so both the
             * config-style full reference and the runtime DO-level
             * reference resolve to it. */
            {
                size_t firstDot = objRef.find ('.');
                if (firstDot != std::string::npos)
                {
                    size_t secondDot = objRef.find ('.', firstDot + 1);
                    if (secondDot != std::string::npos)
                    {
                        std::string doRef = objRef.substr (0, secondDot);
                        if (m_exchangeDefinitionsObjRef.find (doRef)
                            == m_exchangeDefinitionsObjRef.end ())
                        {
                            m_exchangeDefinitionsObjRef.insert ({ doRef, def });
                        }
                    }
                }
            }
        }
    }
}

std::shared_ptr<DataExchangeDefinition>
IEC61850ClientConfig::getExchangeDefinitionByObjRef (const std::string& objRef)
{
    auto it = m_exchangeDefinitionsObjRef.find (objRef);
    if (it != m_exchangeDefinitionsObjRef.end ())
    {
        return it->second;
    }
    return nullptr;
}

std::vector<std::shared_ptr<DataExchangeDefinition> >
IEC61850ClientConfig::getExchangeDefinitionsUnder (const std::string& doRef)
{
    std::vector<std::shared_ptr<DataExchangeDefinition> > defs;
    const std::string prefix = doRef + ".";
    for (const auto& entry : m_exchangeDefinitions)
    {
        const auto& def = entry.second;
        if (def->objRef.compare (0, prefix.size (), prefix) == 0)
            defs.push_back (def);
    }
    return defs;
}

void
IEC61850ClientConfig::importTlsConfig (const std::string& tlsConfig)
{
    Document document;

    if (document.Parse (const_cast<char*> (tlsConfig.c_str ()))
            .HasParseError ())
    {
        Iec61850Utility::log_fatal ("Parsing error in TLS configuration");

        return;
    }

    if (!document.IsObject ())
        return;

    if (!document.HasMember ("tls_conf") || !document["tls_conf"].IsObject ())
    {
        return;
    }

    const Value& tlsConf = document["tls_conf"];

    if (tlsConf.HasMember ("private_key")
        && tlsConf["private_key"].IsString ())
    {
        m_privateKey = tlsConf["private_key"].GetString ();
    }

    if (tlsConf.HasMember ("own_cert") && tlsConf["own_cert"].IsString ())
    {
        m_ownCertificate = tlsConf["own_cert"].GetString ();
    }

    if (tlsConf.HasMember ("ca_certs") && tlsConf["ca_certs"].IsArray ())
    {

        const Value& caCerts = tlsConf["ca_certs"];

        for (const Value& caCert : caCerts.GetArray ())
        {
            if (caCert.HasMember ("cert_file"))
            {
                if (caCert["cert_file"].IsString ())
                {
                    std::string certFileName
                        = caCert["cert_file"].GetString ();

                    m_caCertificates.push_back (certFileName);
                }
            }
        }
    }

    if (tlsConf.HasMember ("remote_certs")
        && tlsConf["remote_certs"].IsArray ())
    {
        const Value& remoteCerts = tlsConf["remote_certs"];

        for (const Value& remoteCert : remoteCerts.GetArray ())
        {
            if (remoteCert.HasMember ("cert_file"))
            {
                if (remoteCert["cert_file"].IsString ())
                {
                    std::string certFileName
                        = remoteCert["cert_file"].GetString ();

                    m_remoteCertificates.push_back (certFileName);
                }
            }
        }
    }
}
