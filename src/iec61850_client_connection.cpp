#include "iec61850_client_connection.hpp"
#include "iec61850_client_config.hpp"
#include <algorithm>
#include <iec61850.hpp>
#include <libiec61850/hal_thread.h>
#include <libiec61850/iec61850_client.h>
#include <libiec61850/mms_value.h>
#include <map>
#include <set>
#include <string>
#include <utils.h>
#include <vector>

IEC61850ClientConnection::IEC61850ClientConnection (
    IEC61850Client* client, IEC61850ClientConfig* config,
    const std::string& ip, const int tcpPort, bool tls,
    OsiParameters* osiParameters)
    : m_client (client), m_config (config), m_osiParameters (osiParameters),
      m_tcpPort (tcpPort), m_serverIp (ip), m_useTls (tls)
{
}

IEC61850ClientConnection::~IEC61850ClientConnection () { Stop (); }

static uint64_t
getMonotonicTimeInMs ()
{
    uint64_t timeVal = 0;

    struct timespec ts;

    if (clock_gettime (CLOCK_MONOTONIC, &ts) == 0)
    {
        timeVal = ((uint64_t)ts.tv_sec * 1000LL) + (ts.tv_nsec / 1000000);
    }

    return timeVal;
}

void
IEC61850ClientConnection::commandTerminationHandler (
    void* parameter, ControlObjectClient connection)
{
    LastApplError lastApplError
        = ControlObjectClient_getLastApplError (connection);
    if (lastApplError.error != CONTROL_ERROR_NO_ERROR)
    {
        logControlErrors (
            lastApplError.addCause, lastApplError.error,
            std::string (ControlObjectClient_getObjectReference (connection)));
        Iec61850Utility::log_error ("Couldn't terminate command");
        return;
    }

    auto connectionCosPair
        = (std::pair<IEC61850ClientConnection*, ControlObjectStruct*>*)
            parameter;
    IEC61850ClientConnection* con = connectionCosPair->first;
    ControlObjectStruct* cos = connectionCosPair->second;

    cos->state = CONTROL_IDLE;
    con->sendActTerm (cos);
}

// LCOV_EXCL_START
void
IEC61850ClientConnection::logControlErrors (ControlAddCause addCause,
                                            ControlLastApplError lastApplError,
                                            const std::string& info)
{
    Iec61850Utility::log_error ("In here : %s", info.c_str ());
    switch (addCause)
    {
    case ADD_CAUSE_UNKNOWN:
        Iec61850Utility::log_error ("Unknown add cause");
        break;
    case ADD_CAUSE_NOT_SUPPORTED:
        Iec61850Utility::log_error ("Add cause not supported");
        break;
    case ADD_CAUSE_BLOCKED_BY_SWITCHING_HIERARCHY:
        Iec61850Utility::log_error ("Blocked by switching hierarchy");
        break;
    case ADD_CAUSE_SELECT_FAILED:
        Iec61850Utility::log_error ("Select failed");
        break;
    case ADD_CAUSE_INVALID_POSITION:
        Iec61850Utility::log_error ("Invalid position");
        break;
    case ADD_CAUSE_POSITION_REACHED:
        Iec61850Utility::log_error ("Position reached");
        break;
    case ADD_CAUSE_PARAMETER_CHANGE_IN_EXECUTION:
        Iec61850Utility::log_error ("Parameter change in execution");
        break;
    case ADD_CAUSE_STEP_LIMIT:
        Iec61850Utility::log_error ("Step limit reached");
        break;
    case ADD_CAUSE_BLOCKED_BY_MODE:
        Iec61850Utility::log_error ("Blocked by mode");
        break;
    case ADD_CAUSE_BLOCKED_BY_PROCESS:
        Iec61850Utility::log_error ("Blocked by process");
        break;
    case ADD_CAUSE_BLOCKED_BY_INTERLOCKING:
        Iec61850Utility::log_error ("Blocked by interlocking");
        break;
    case ADD_CAUSE_BLOCKED_BY_SYNCHROCHECK:
        Iec61850Utility::log_error ("Blocked by synchrocheck");
        break;
    case ADD_CAUSE_COMMAND_ALREADY_IN_EXECUTION:
        Iec61850Utility::log_error ("Command already in execution");
        break;
    case ADD_CAUSE_BLOCKED_BY_HEALTH:
        Iec61850Utility::log_error ("Blocked by health status");
        break;
    case ADD_CAUSE_1_OF_N_CONTROL:
        Iec61850Utility::log_error ("1 of N control error");
        break;
    case ADD_CAUSE_ABORTION_BY_CANCEL:
        Iec61850Utility::log_error ("Aborted by cancel");
        break;
    case ADD_CAUSE_TIME_LIMIT_OVER:
        Iec61850Utility::log_error ("Time limit exceeded");
        break;
    case ADD_CAUSE_ABORTION_BY_TRIP:
        Iec61850Utility::log_error ("Aborted by trip");
        break;
    case ADD_CAUSE_OBJECT_NOT_SELECTED:
        Iec61850Utility::log_error ("Object not selected");
        break;
    case ADD_CAUSE_OBJECT_ALREADY_SELECTED:
        Iec61850Utility::log_error ("Object already selected");
        break;
    case ADD_CAUSE_NO_ACCESS_AUTHORITY:
        Iec61850Utility::log_error ("No access authority");
        break;
    case ADD_CAUSE_ENDED_WITH_OVERSHOOT:
        Iec61850Utility::log_error ("Ended with overshoot");
        break;
    case ADD_CAUSE_ABORTION_DUE_TO_DEVIATION:
        Iec61850Utility::log_error ("Aborted due to deviation");
        break;
    case ADD_CAUSE_ABORTION_BY_COMMUNICATION_LOSS:
        Iec61850Utility::log_error ("Aborted by communication loss");
        break;
    case ADD_CAUSE_ABORTION_BY_COMMAND:
        Iec61850Utility::log_error ("Aborted by command");
        break;
    case ADD_CAUSE_NONE:
        Iec61850Utility::log_info ("No add cause error");
        break;
    case ADD_CAUSE_INCONSISTENT_PARAMETERS:
        Iec61850Utility::log_error ("Inconsistent parameters");
        break;
    case ADD_CAUSE_LOCKED_BY_OTHER_CLIENT:
        Iec61850Utility::log_error ("Locked by another client");
        break;
    }

    switch (lastApplError)
    {
    case CONTROL_ERROR_NO_ERROR:
        Iec61850Utility::log_info ("No last application error");
        break;
    case CONTROL_ERROR_UNKNOWN:
        Iec61850Utility::log_error ("Unknown last application error");
        break;
    case CONTROL_ERROR_TIMEOUT_TEST:
        Iec61850Utility::log_error ("Timeout test error");
        break;
    case CONTROL_ERROR_OPERATOR_TEST:
        Iec61850Utility::log_error ("Operator test error");
        break;
    }
}
// LCOV_EXCL_STOP

void
IEC61850ClientConnection::m_setOsiConnectionParameters ()
{
    MmsConnection mmsConnection
        = IedConnection_getMmsConnection (m_connection);
    IsoConnectionParameters libiecIsoParams
        = MmsConnection_getIsoConnectionParameters (mmsConnection);
    const OsiParameters& osiParams = *m_osiParameters;

    // set Remote 'AP Title' and 'AE Qualifier'
    if (!osiParams.remoteApTitle.empty ())
    {
        IsoConnectionParameters_setRemoteApTitle (
            libiecIsoParams, osiParams.remoteApTitle.c_str (),
            osiParams.remoteAeQualifier);
    }

    // set Local 'AP Title' and 'AE Qualifier'
    if (!osiParams.localApTitle.empty ())
    {
        IsoConnectionParameters_setLocalApTitle (
            libiecIsoParams, osiParams.localApTitle.c_str (),
            osiParams.localAeQualifier);
    }

    /* change parameters for presentation, session and transport layers */
    IsoConnectionParameters_setRemoteAddresses (
        libiecIsoParams, osiParams.remotePSelector, osiParams.remoteSSelector,
        osiParams.localTSelector);
    IsoConnectionParameters_setLocalAddresses (
        libiecIsoParams, osiParams.localPSelector, osiParams.localSSelector,
        osiParams.remoteTSelector);
}

void
IEC61850ClientConnection::m_configDatasets ()
{
    for (const auto& pair : m_config->getDatasets ())
    {
        IedClientError error;
        std::shared_ptr<Dataset> dataset = pair.second;

        if (dataset->dynamic)
        {
            bool createDataset = true;

            Iec61850Utility::log_debug ("Create new dataset %s",
                                        dataset->datasetRef.c_str ());

            bool isDeletable = false;

            LinkedList dsDir = IedConnection_getDataSetDirectory(m_connection, &error, dataset->datasetRef.c_str(), &isDeletable);

            if (error == IED_ERROR_OK)
            {
                if (isDeletable == false) {
                    Iec61850Utility::log_error("Dataset %s already exists and cannot be deleted -> is static?", dataset->datasetRef.c_str());
                    createDataset = false;
                }
                else {
                    Iec61850Utility::log_info("Delete existing dataset %s", dataset->datasetRef.c_str());

                    if (IedConnection_deleteDataSet(m_connection, &error, dataset->datasetRef.c_str()) == false) {
                        m_client->logIedClientError (error, "Delete Dataset");
                        createDataset = false;
                    }
                }

                LinkedList_destroy(dsDir);
            }

            if (createDataset)
            {
                LinkedList newDataSetEntries = LinkedList_create ();

                if (newDataSetEntries == nullptr)
                {
                    continue;
                }

                for (const auto& entry : dataset->entries)
                {
                    char* strCopy
                        = static_cast<char*> (malloc (entry.length () + 1));
                    if (strCopy != nullptr)
                    {
                        std::strcpy (strCopy, entry.c_str ());
                        LinkedList_add (newDataSetEntries,
                                        static_cast<void*> (strCopy));
                    }
                }

                IedConnection_createDataSet (m_connection, &error,
                                            dataset->datasetRef.c_str (),
                                            newDataSetEntries);

                if (error != IED_ERROR_OK)
                {
                    m_client->logIedClientError (error, "Create Dataset");
                }

                LinkedList_destroyDeep (newDataSetEntries, free);
            }
        }
    }
}

void
IEC61850ClientConnection::writeVariableHandler (uint32_t invokeId,
                                                void* parameter, MmsError err,
                                                MmsDataAccessError accessError)
{
    IedConnection self = (IedConnection)parameter;
}

void
IEC61850ClientConnection::reportCallbackFunction (void* parameter,
                                                  ClientReport report)
{
    auto pair = (std::pair<IEC61850ClientConnection*, LinkedList>*)parameter;
    IEC61850ClientConnection* con = pair->first;
    LinkedList dataSetDirectory = pair->second;

    MmsValue const* dataSetValues = ClientReport_getDataSetValues (report);

    char buf[1024];
    if(ClientReport_getEntryId(report) != nullptr){
        if(con->m_client->lastEntryId !=nullptr){
            MmsValue_delete(con->m_client->lastEntryId);
        }
        con->m_client->lastEntryId = MmsValue_clone(ClientReport_getEntryId(report));
        if(con->m_client->lastEntryId!=nullptr){
            MmsValue_printToBuffer(con->m_client->lastEntryId,buf,1024);
        }
    }

    Iec61850Utility::log_debug ("received report for %s with rptId %s entryId %s",
                                ClientReport_getRcbReference (report),
                                ClientReport_getRptId (report),
                                con->m_client->lastEntryId ? buf : "NULL");

    if(ClientReport_hasBufOvfl(report) && ClientReport_getBufOvfl(report)){
        Iec61850Utility::log_warn("Buffer overflow bit set for report with rptId %s and entryId %s",
                                ClientReport_getRptId (report),
                                con->m_client->lastEntryId ? buf : "NULL");
    }                            

    uint64_t unixTime = 0;

    if (ClientReport_hasTimestamp (report))
    {
        unixTime = ClientReport_getTimestamp (report);

        Iec61850Utility::log_debug ("  report contains timestamp (%u)",
                                    (unsigned int)(unixTime / 1000));
    }

    if (!dataSetDirectory)
        return;

    for (int i = 0; i < LinkedList_size (dataSetDirectory); i++)
    {
        ReasonForInclusion reason
            = ClientReport_getReasonForInclusion (report, i);

        if (reason == IEC61850_REASON_NOT_INCLUDED)
            continue;

        LinkedList entry = LinkedList_get (dataSetDirectory, i);

        auto* entryName = (char*)entry->data;
        if (!dataSetValues)
            continue;
        MmsValue* value = MmsValue_getElement (dataSetValues, i);
        if (!value)
            continue;

        Iec61850Utility::log_debug ("%s (included for reason %i)", entryName,
                                    reason);

        con->m_client->handleValue (std::string (entryName), value, unixTime);
    }
}

static int
configureRcb (const std::shared_ptr<ReportSubscription>& rs,
              ClientReportControlBlock rcb, bool firstTimeConnect, MmsValue* lastEntryId)
{
    uint32_t parametersMask = 0;

    bool isBuffered = ClientReportControlBlock_isBuffered (rcb);

    if (isBuffered)
    {
        parametersMask |= RCB_ELEMENT_OPT_FLDS;
        ClientReportControlBlock_setOptFlds(rcb,RPT_OPT_REASON_FOR_INCLUSION | RPT_OPT_ENTRY_ID | RPT_OPT_TIME_STAMP| RPT_OPT_DATA_SET);

        if (ClientReportControlBlock_hasResvTms(rcb))
        {
            parametersMask |= RCB_ELEMENT_RESV_TMS;
            ClientReportControlBlock_setResvTms (rcb, 1000);
        }

        if (firstTimeConnect)
        {
            parametersMask |= RCB_ELEMENT_PURGE_BUF;
            ClientReportControlBlock_setPurgeBuf (rcb, true);
        }
        else{
            char buf[1024];
            if(lastEntryId!=nullptr){
                MmsValue_printToBuffer(lastEntryId,buf,1024);
            }
            Iec61850Utility::log_debug("Reconnecting, send Entry ID %s for RCB %s", lastEntryId != nullptr ? buf : "NULL",  rs->rcbRef.c_str());
            ClientReportControlBlock_setEntryId(rcb,lastEntryId);

            parametersMask |= RCB_ELEMENT_ENTRY_ID;
        }
    }
    else
    {
        ClientReportControlBlock_setResv (rcb, true);
        parametersMask |= RCB_ELEMENT_RESV;
    }

    if (rs->trgops != -1)
    {
        parametersMask |= RCB_ELEMENT_TRG_OPS;
        ClientReportControlBlock_setTrgOps (rcb, rs->trgops);
    }
    if (rs->buftm != -1)
    {
        parametersMask |= RCB_ELEMENT_BUF_TM;
        ClientReportControlBlock_setBufTm (rcb, rs->buftm);
    }
    if (rs->intgpd != -1)
    {
        parametersMask |= RCB_ELEMENT_INTG_PD;
        ClientReportControlBlock_setIntgPd (rcb, rs->intgpd);
    }

    if (!rs->datasetRef.empty ())
    {
        std::string modifiedDataSetRef = rs->datasetRef;
        std::replace (modifiedDataSetRef.begin (), modifiedDataSetRef.end (),
                      '.', '$');
        // Write DatSet only when the RCB is not already bound to it. Relays
        // whose ICD declares ReportSettings datSet="Conf"/"Fix" (e.g. GE
        // P14D FDR1_BCU) refuse ANY DatSet write - and since all elements go
        // in one request, that refusal ("access denied") also stops RptEna,
        // so no report is ever enabled.
        const char* current = ClientReportControlBlock_getDataSetReference (rcb);
        std::string cur = current ? current : "";
        std::replace (cur.begin (), cur.end (), '.', '$');
        if (cur != modifiedDataSetRef)
        {
            parametersMask |= RCB_ELEMENT_DATSET;
            ClientReportControlBlock_setDataSetReference (
                rcb, modifiedDataSetRef.c_str ());
        }
    }

    if (rs->gi)
    {
        parametersMask |= RCB_ELEMENT_GI;
        ClientReportControlBlock_setGI (rcb, rs->gi);
    }

    ClientReportControlBlock_setRptEna (rcb, true);
    parametersMask |= RCB_ELEMENT_RPT_ENA;

    return parametersMask;
}

void
IEC61850ClientConnection::m_configRcb ()
{
    /* Per dataset: RCBs that could not be enabled, and whether at least one
     * RCB on it was. Decided after every RCB was tried, so two RCBs on one
     * dataset (e.g. a BR and an RP) give the same result in any order. */
    std::map<std::string, std::vector<std::string> > failedRcbs;
    std::set<std::string> reportedDatasets;

    for (const auto& pair : m_config->getReportSubscriptions ())
    {
        IedClientError error;
        std::shared_ptr<ReportSubscription> rs = pair.second;
        ClientReportControlBlock rcb = nullptr;
        ClientDataSet clientDataSet = nullptr;
        LinkedList dataSetDirectory = nullptr;

        std::stringstream ss;
        ss << "reportsubscription - rcbref: " << rs->rcbRef
           << ", datasetref: " << rs->datasetRef << ", trgops: " << rs->trgops
           << ", buftm: " << rs->buftm << ", intgpd: " << rs->intgpd;
        Iec61850Utility::log_debug ("%s", ss.str ().c_str ());

        dataSetDirectory = IedConnection_getDataSetDirectory (
            m_connection, &error, rs->datasetRef.c_str (), nullptr);

        if (error != IED_ERROR_OK)
        {
            Iec61850Utility::log_error (
                "Reading data set directory failed! %s", rs->datasetRef.c_str());
            failedRcbs[rs->datasetRef].push_back (rs->rcbRef);
            continue;
        }

        clientDataSet = IedConnection_readDataSetValues (
            m_connection, &error, rs->datasetRef.c_str (), nullptr);

        if (clientDataSet == nullptr)
        {
            Iec61850Utility::log_error ("Failed to read dataset\n");
            failedRcbs[rs->datasetRef].push_back (rs->rcbRef);
            continue;
        }

        rcb = IedConnection_getRCBValues (m_connection, &error,
                                          rs->rcbRef.c_str (), nullptr);

        if (error != IED_ERROR_OK)
        {
            m_client->logIedClientError(error,"GetRCBValues " + rs->rcbRef);
            failedRcbs[rs->datasetRef].push_back (rs->rcbRef);
            continue;
        }

        uint32_t parametersMask
            = configureRcb (rs, rcb, m_client->firstTimeConnect,m_client->lastEntryId);

        auto connDataSetPair
            = new std::pair<IEC61850ClientConnection*, LinkedList> (
                this, dataSetDirectory);
        m_connDataSetDirectoryPairs.push_back (connDataSetPair);

        IedConnection_installReportHandler (
            m_connection,
            (rs->rcbRef.substr (0, rs->rcbRef.size ())).c_str (),
            ClientReportControlBlock_getRptId (rcb), reportCallbackFunction,
            static_cast<void*> (connDataSetPair));


        IedConnection_setRCBValues (m_connection, &error, rcb, parametersMask,
                                true);

        if (error == IED_ERROR_ACCESS_DENIED)
        {
            // The relay refused one of the optional elements (trigger
            // options, integrity period, buffer time, DatSet ...). Fall back
            // to the RCB's own configured settings: reserve + GI + enable.
            uint32_t minimal = parametersMask & (RCB_ELEMENT_RESV | RCB_ELEMENT_RESV_TMS
                                                 | RCB_ELEMENT_PURGE_BUF | RCB_ELEMENT_ENTRY_ID
                                                 | RCB_ELEMENT_GI | RCB_ELEMENT_RPT_ENA);
            Iec61850Utility::log_warn ("Set RCB Values %s denied (mask 0x%x) - retrying with the RCB's own settings (mask 0x%x)",
                                       rs->rcbRef.c_str (), parametersMask, minimal);
            IedConnection_setRCBValues (m_connection, &error, rcb, minimal, true);
        }

        if (clientDataSet)
            ClientDataSet_destroy (clientDataSet);

        if (rcb)
            ClientReportControlBlock_destroy (rcb);

        if (error != IED_ERROR_OK)
        {
            // name the RCB, and carry on with the others - a single refused
            // RCB used to `return` here and leave every RCB disabled
            m_client->logIedClientError (error, "Set RCB Values " + rs->rcbRef);
            failedRcbs[rs->datasetRef].push_back (rs->rcbRef);
            continue;
        }
        Iec61850Utility::log_info ("RCB %s enabled", rs->rcbRef.c_str ());
        reportedDatasets.insert (rs->datasetRef);
    }

    for (const std::string& ds : reportedDatasets)
    {
        /* Report-only again if an earlier connection had to poll them. */
        size_t back = m_config->setDatasetMembersPolled (ds, false);
        if (back)
            Iec61850Utility::log_info ("%zu points of %s back to report only",
                                       back, ds.c_str ());
    }
    for (const auto& failed : failedRcbs)
    {
        if (reportedDatasets.count (failed.first))
            continue;   // another RCB on this dataset delivers its points
        for (const std::string& rcbRef : failed.second)
            m_pollInsteadOfReport (rcbRef, failed.first);
    }
}

void
IEC61850ClientConnection::m_pollInsteadOfReport (
    const std::string& rcbRef, const std::string& datasetRef)
{
    /* The RCB is missing on the IED, refused, or its dataset can't be read
     * (an ICD can list RCBs the device doesn't have - dockerfactory R112's
     * METER_B01/PROT_B01). Its points would otherwise get no value at all;
     * poll them until a later connection enables the RCB. */
    size_t n = m_config->setDatasetMembersPolled (datasetRef, true);
    Iec61850Utility::log_warn ("RCB %s not enabled - polling %zu points of %s instead",
                               rcbRef.c_str (), n, datasetRef.c_str ());
}

void
IEC61850ClientConnection::m_setVarSpecs ()
{
    IedClientError err;
    for (const auto& entry : m_config->ExchangeDefinition ())
    {
        auto def = entry.second;
        FunctionalConstraint fc = def->cdcType == MV || def->cdcType == APC
                                      ? IEC61850_FC_MX
                                      : IEC61850_FC_ST;

        /* def->objRef includes the DA suffix (e.g. "...GGIO1.Ind001.stVal"),
         * but the runtime read (handleValue) always reads at the DO level
         * ("...GGIO1.Ind001"), returning a struct with stVal/q/t sub-
         * elements. Fetching the spec against the full DA-suffixed path
         * instead describes the scalar leaf, so every later
         * MmsValue_getSubElement(mmsvalue, spec, "stVal"/"mag") lookup
         * fails with "No stVal/mag found" even though the value read
         * itself succeeds. Truncate to the DO level here to match. */
        std::string doRef = def->objRef;
        size_t firstDot = doRef.find ('.');
        if (firstDot != std::string::npos)
        {
            size_t secondDot = doRef.find ('.', firstDot + 1);
            if (secondDot != std::string::npos)
                doRef.erase (secondDot);
        }

        MmsVariableSpecification* spec
            = getVariableSpec (&err, doRef.c_str (), fc);
        if (spec)
        {
            def->spec = spec;
        }
    }
}

void
IEC61850ClientConnection::m_initialiseControlObjects ()
{
    for (const auto& entry : m_config->ExchangeDefinition ())
    {
        auto def = entry.second;
        if (def->cdcType < SPC || def->cdcType >= SPG)
            continue;
        IedClientError err;
        MmsValue* temp = IedConnection_readObject (
            m_connection, &err, (def->objRef+".ctlModel").c_str(), IEC61850_FC_ST);
        ControlModel model = (ControlModel) MmsValue_toInt32(temp);   
        if (err != IED_ERROR_OK)
        {
            m_client->logIedClientError (err, "Initialise control object");
            continue;
        }
        MmsValue_delete (temp);
        auto co = new ControlObjectStruct;
        co->client = ControlObjectClient_create (def->objRef.c_str (), m_connection);
        if(!co->client){
          if(model != CONTROL_MODEL_STATUS_ONLY){
            Iec61850Utility::log_warn ("Failed to create Control ObjectClient %s , %s ",
                                    entry.first.c_str (), def->objRef.c_str ());
          }
          delete co;                           
          continue;  
        }
        co->mode = ControlObjectClient_getControlModel (co->client);
        co->state = CONTROL_IDLE;
        co->label = entry.first;
        switch (def->cdcType)
        {
        case SPC:
        case DPC: {
            co->value = MmsValue_newBoolean (false);
            break;
        }
        case BSC: {
            co->value = MmsValue_newBitString (2);
            break;
        }
        case APC: {
            co->value = MmsValue_newFloat (0.0);
            break;
        }
        case INC: {
            co->value = MmsValue_newIntegerFromInt32 (0);
            break;
        }
        default: {
            Iec61850Utility::log_error ("Invalid cdc type");
            return;
        }
        }
        Iec61850Utility::log_debug ("Added control object %s , %s ",
                                    co->label.c_str (), def->objRef.c_str ());
        m_controlObjects.insert ({ def->objRef, co });
    }
}

void
IEC61850ClientConnection::Start ()
{
    if (!m_started)
    {
        m_started = true;

        m_conThread
            = new std::thread (&IEC61850ClientConnection::_conThread, this);
    }
}

/* The report handlers installed on m_connection get their
 * m_connDataSetDirectoryPairs entry as parameter and use the exchange
 * definitions' variable specs. Both used to be freed FIRST, while the
 * connection - and its receive thread delivering reports - was still alive,
 * so a report arriving during clean-up ran reportCallbackFunction on freed
 * memory and crashed the south service (local TestIED2/3, 2026-11-27). They
 * are now freed only after the connection is destroyed. */
void
IEC61850ClientConnection::cleanUp ()
{
    for(const auto &dataset: m_config->getDatasets()){
        if(dataset.second->dynamic){
            for(const auto &rcb : m_config->getReportSubscriptions()){
                if(rcb.second->datasetRef == dataset.second->datasetRef){
                    IedClientError error = IED_ERROR_OK;
                    if(m_connection && IedConnection_getState(m_connection) == IED_STATE_CONNECTED){

                        ClientReportControlBlock block = IedConnection_getRCBValues (m_connection, &error,
                                            rcb.second->rcbRef.c_str (), nullptr);
                        
                        if(!block){
                            Iec61850Utility::log_debug("RCB %s not found, continue", rcb.second->rcbRef.c_str());
                            m_client->logIedClientError(error, "Get RCB in clean up");
                            continue;
                        }

                        ClientReportControlBlock_setRptEna(block,false);
                        ClientReportControlBlock_setDataSetReference(block, "");

                        IedConnection_setRCBValues(m_connection,&error,block, RCB_ELEMENT_RPT_ENA | RCB_ELEMENT_DATSET, true);
                        
                        if(error!=IED_ERROR_OK){
                            m_client->logIedClientError(error,"Remove dynamic dataset " + dataset.second->datasetRef + " from RCB " + rcb.second->rcbRef);
                        }
                        else{
                            Iec61850Utility::log_debug("Update RCB %s", rcb.second->rcbRef.c_str());
                        }
                        ClientReportControlBlock_destroy(block);

                        std::string modifiedDatasetRef = dataset.second->datasetRef;

                        if(!IedConnection_deleteDataSet(m_connection,&error,modifiedDatasetRef.c_str())){
                            m_client->logIedClientError(error, "Delete dynamic dataset " + modifiedDatasetRef);
                        }
                    }   
                }
            }
        
        }
    }

    for(const auto &rcb : m_config->getReportSubscriptions()){
        IedClientError error = IED_ERROR_OK;
        if(m_connection && IedConnection_getState(m_connection) == IED_STATE_CONNECTED){

            ClientReportControlBlock block = IedConnection_getRCBValues (m_connection, &error,
                                rcb.second->rcbRef.c_str (), nullptr);
            
            if(!block){
                Iec61850Utility::log_debug("RCB %s not found, continue", rcb.second->rcbRef.c_str());
                m_client->logIedClientError(error, "Get RCB in clean up");
                continue;
            }

            ClientReportControlBlock_setRptEna(block,false);

            IedConnection_setRCBValues(m_connection,&error,block, RCB_ELEMENT_RPT_ENA, true);
            
            if(error!=IED_ERROR_OK){
                m_client->logIedClientError(error,"Disable RCB " + rcb.second->rcbRef);
            }
            else{
                Iec61850Utility::log_debug("Disabled RCB %s", rcb.second->rcbRef.c_str());
            }
            ClientReportControlBlock_destroy(block);
        }
    }   

    if (!m_controlObjects.empty ())
    {
        for (auto& co : m_controlObjects)
        {
            ControlObjectStruct* cos = co.second;
            if (cos)
            {
                if (cos->client)
                {
                    if (cos->client)
                        ControlObjectClient_destroy (cos->client);
                    cos->client = nullptr;
                }
                if (cos->value)
                {
                    MmsValue_delete (cos->value);
                    cos->value = nullptr;
                }
                delete cos;
            }
        }
        m_controlObjects.clear ();
    }

    
    if (!m_connControlPairs.empty ())
    {
        for (auto& cc : m_connControlPairs)
        {
            delete cc;
        }
        m_connControlPairs.clear ();
    }

    IedClientError err;

    if (m_connection)
    {
        IedConnection_close (m_connection);
        IedConnection_abortAsync (m_connection, &err);
        IedConnection_destroy (m_connection);
        m_connection = nullptr;
    }

    /* Connection gone: no report callback can run any more. */
    if (!m_connDataSetDirectoryPairs.empty ())
    {
        for (const auto& entry : m_connDataSetDirectoryPairs)
        {
            LinkedList dataSetDirectory = entry->second;
            LinkedList_destroy (dataSetDirectory);
            delete entry;
        }
        m_connDataSetDirectoryPairs.clear ();
    }

    if (!m_config->ExchangeDefinition ().empty ())
    {
        for (const auto& def : m_config->ExchangeDefinition ())
        {
            if (def.second->spec)
            {
                MmsVariableSpecification_destroy (def.second->spec);
                def.second->spec = nullptr;
            }
        }
    }

    if (m_tlsConfig != nullptr)
    {
        TLSConfiguration_destroy (m_tlsConfig);
    }
    m_tlsConfig = nullptr;
}

void
IEC61850ClientConnection::Stop ()
{
    if (!m_started)
        return;

    {
        std::lock_guard<std::mutex> lock (m_conLock);
        m_started = false;
    }
    if (m_conThread)
    {
        m_conThread->join ();
        delete m_conThread;
        m_conThread = nullptr;
    }
}

bool
IEC61850ClientConnection::prepareConnection ()
{
    if (UseTLS ())
    {
        TLSConfiguration tlsConfig = TLSConfiguration_create ();

        bool tlsConfigOk = true;

        std::string certificateStore
            = getDataDir () + std::string ("/etc/certs/");
        std::string certificateStorePem
            = getDataDir () + std::string ("/etc/certs/pem/");

        if (m_config->GetOwnCertificate ().length () == 0
            || m_config->GetPrivateKey ().length () == 0)
        {
            Iec61850Utility::log_error (
                "No private key and/or certificate configured for client");
            tlsConfigOk = false;
        }
        else
        {
            std::string privateKeyFile
                = certificateStore + m_config->GetPrivateKey ();

            if (access (privateKeyFile.c_str (), R_OK) == 0)
            {
                if (TLSConfiguration_setOwnKeyFromFile (
                        tlsConfig, privateKeyFile.c_str (), nullptr)
                    == false)
                {
                    Iec61850Utility::log_error (
                        "Failed to load private key file: %s",
                        privateKeyFile.c_str ());
                    tlsConfigOk = false;
                }
            }
            else
            {
                Iec61850Utility::log_error (
                    "Failed to access private key file: %s",
                    privateKeyFile.c_str ());
                tlsConfigOk = false;
            }

            std::string clientCert = m_config->GetOwnCertificate ();
            bool isPemClientCertificate
                = clientCert.rfind (".pem") == clientCert.size () - 4;

            std::string clientCertFile;

            if (isPemClientCertificate)
                clientCertFile = certificateStorePem + clientCert;
            else
                clientCertFile = certificateStore + clientCert;

            if (access (clientCertFile.c_str (), R_OK) == 0)
            {
                if (TLSConfiguration_setOwnCertificateFromFile (
                        tlsConfig, clientCertFile.c_str ())
                    == false)
                {
                    Iec61850Utility::log_error (
                        "Failed to load client certificate file: %s",
                        clientCertFile.c_str ());
                    tlsConfigOk = false;
                }
            }
            else
            {
                Iec61850Utility::log_error (
                    "Failed to access client certificate file: %s",
                    clientCertFile.c_str ());
                tlsConfigOk = false;
            }
        }

        if (!m_config->GetRemoteCertificates ().empty ())
        {
            TLSConfiguration_setAllowOnlyKnownCertificates (tlsConfig, true);

            for (const std::string& remoteCert :
                 m_config->GetRemoteCertificates ())
            {
                bool isPemRemoteCertificate
                    = remoteCert.rfind (".pem") == remoteCert.size () - 4;

                std::string remoteCertFile;

                if (isPemRemoteCertificate)
                    remoteCertFile = certificateStorePem + remoteCert;
                else
                    remoteCertFile = certificateStore + remoteCert;

                if (access (remoteCertFile.c_str (), R_OK) == 0)
                {
                    if (TLSConfiguration_addAllowedCertificateFromFile (
                            tlsConfig, remoteCertFile.c_str ())
                        == false)
                    {
                        Iec61850Utility::log_warn (
                            "Failed to load remote certificate file: %s -> "
                            "ignore certificate",
                            remoteCertFile.c_str ());
                    }
                }
                else
                {
                    Iec61850Utility::log_warn (
                        "Failed to access remote certificate file: %s -> "
                        "ignore certificate",
                        remoteCertFile.c_str ());
                }
            }
        }
        else
        {
            TLSConfiguration_setAllowOnlyKnownCertificates (tlsConfig, false);
        }

        if (m_config->GetCaCertificates ().size () > 0)
        {
            TLSConfiguration_setChainValidation (tlsConfig, true);

            for (const std::string& caCert : m_config->GetCaCertificates ())
            {
                bool isPemCaCertificate
                    = caCert.rfind (".pem") == caCert.size () - 4;

                std::string caCertFile;

                if (isPemCaCertificate)
                    caCertFile = certificateStorePem + caCert;
                else
                    caCertFile = certificateStore + caCert;

                if (access (caCertFile.c_str (), R_OK) == 0)
                {
                    if (TLSConfiguration_addCACertificateFromFile (
                            tlsConfig, caCertFile.c_str ())
                        == false)
                    {
                        Iec61850Utility::log_warn (
                            "Failed to load CA certificate file: %s -> ignore "
                            "certificate",
                            caCertFile.c_str ());
                    }
                }
                else
                {
                    Iec61850Utility::log_warn (
                        "Failed to access CA certificate file: %s -> ignore "
                        "certificate",
                        caCertFile.c_str ());
                }
            }
        }
        else
        {
            TLSConfiguration_setChainValidation (tlsConfig, false);
        }

        if (tlsConfigOk)
        {

            TLSConfiguration_setRenegotiationTime (tlsConfig, 60000);

            m_connection = IedConnection_createWithTlsSupport (tlsConfig);

            if (m_connection)
            {
                m_tlsConfig = tlsConfig;
            }
            else
            {
                printf ("TLS configuration failed\n");
                TLSConfiguration_destroy (tlsConfig);
            }
        }
        else
        {
            printf ("TLS configuration failed\n");
            Iec61850Utility::log_error ("TLS configuration failed");
        }
    }
    else
    {
        m_connection = IedConnection_create ();
    }

    return m_connection != nullptr;
}

/* Disconnect() is called from the outer connection thread
 * (IEC61850Client::_monitoringThread) when a connect does not complete within
 * backupConnectionTimeout. It used to run without m_conLock, so it could
 * destroy m_connection while _conThread was still in its post-connect setup
 * (m_setVarSpecs / m_configDatasets / m_configRcb, slow with many points):
 * the setup's MMS reads then failed ("Reading data set directory failed"),
 * _conThread still marked the connection CONNECTED and the next
 * IedConnection_getState(nullptr) crashed the south service (seen on local
 * TestIED2/3 and on 11-26 TestIED3/4/5). Taking the lock makes it wait for
 * the setup to finish and then clean up safely. */
void
IEC61850ClientConnection::Disconnect ()
{
    std::lock_guard<std::mutex> lock (m_conLock);
    m_disconnectLocked ();
}

void
IEC61850ClientConnection::m_disconnectLocked ()
{
    m_connecting = false;
    m_connected = false;
    m_connect = false;
    m_connectionState = CON_STATE_IDLE;
    cleanUp ();
}

void
IEC61850ClientConnection::Connect ()
{
    m_connect = true;
}

MmsVariableSpecification*
IEC61850ClientConnection::getVariableSpec (IedClientError* error,
                                           const char* objRef,
                                           FunctionalConstraint fc)
{
    MmsVariableSpecification* varSpec
        = IedConnection_getVariableSpecification (m_connection, error, objRef,
                                                  fc);
    return varSpec;
}

MmsValue*
IEC61850ClientConnection::readValue (IedClientError* error, const char* objRef,
                                     FunctionalConstraint fc)
{
    MmsValue* value
        = IedConnection_readObject (m_connection, error, objRef, fc);
    return value;
}

MmsValue*
IEC61850ClientConnection::readDatasetValues (IedClientError* error,
                                             const char* datasetRef)
{
    ClientDataSet dataset = IedConnection_readDataSetValues (
        m_connection, error, datasetRef, nullptr);
    if (*error == IED_ERROR_OK)
    {
        ClientDataSet_destroy (dataset);
        return ClientDataSet_getValues (dataset);
    }
    return nullptr;
}

void
IEC61850ClientConnection::controlActionHandler (uint32_t invokeId,
                                                void* parameter,
                                                IedClientError err,
                                                ControlActionType type,
                                                bool success)
{
    if (success)
    {
        auto connectionCosPair
            = (std::pair<IEC61850ClientConnection*, ControlObjectStruct*>*)
                parameter;

        ControlObjectStruct* cos = connectionCosPair->second;

        IEC61850ClientConnection* connection = connectionCosPair->first;
        switch (type)
        {
        case CONTROL_ACTION_TYPE_OPERATE: {
            if (cos->mode == CONTROL_MODEL_SBO_ENHANCED
                || cos->mode == CONTROL_MODEL_DIRECT_ENHANCED)
            {
                cos->state = CONTROL_WAIT_FOR_ACT_TERM;
            }
            else
            {
                cos->state = CONTROL_IDLE;
            }
            connection->sendActCon (cos);
            break;
        }
        case CONTROL_ACTION_TYPE_SELECT: {
            cos->state = CONTROL_SELECTED;
            break;
        }
        case CONTROL_ACTION_TYPE_CANCEL: {
            break;
        }
        }
    }
}

void
IEC61850ClientConnection::executePeriodicTasks ()
{
    uint64_t currentTime = getMonotonicTimeInMs ();
    if (m_config->getPollingInterval () > 0
        && currentTime >= m_nextPollingTime)
    {
        m_client->handleAllValues ();
        m_nextPollingTime = currentTime + m_config->getPollingInterval ();
    }

    for (const auto& co : m_controlObjects)
    {
        ControlObjectStruct* cos = co.second;

        auto pair = std::make_shared<
            std::pair<IEC61850ClientConnection*, ControlObjectStruct*> > (this,
                                                                          cos);

        if (cos->state == CONTROL_IDLE)
            continue;
        else if (cos->state == CONTROL_SELECTED)
        {
            IedClientError error;
            ControlObjectClient_operateAsync (cos->client, &error, cos->value,
                                              0, controlActionHandler,
                                              pair.get ());
        }
    }
}

void
IEC61850ClientConnection::_conThread ()
{
    try
    {
        while (m_started)
        {
            {
                if (m_connect)
                {
                    IedConnectionState newState;
                    switch (m_connectionState)
                    {
                    case CON_STATE_IDLE:

                    {

                        if (m_connection != nullptr)
                        {
                            {
                                std::lock_guard<std::mutex> lock (m_conLock);
                                IedConnection_destroy (m_connection);
                                m_connection = nullptr;
                            }
                        }

                        if (prepareConnection ())
                        {
                            IedClientError error;
                            {
                                std::lock_guard<std::mutex> lock (m_conLock);
                                m_connectionState = CON_STATE_CONNECTING;
                                m_connecting = true;
                                m_delayExpirationTime
                                    = getMonotonicTimeInMs () + 10000;
                                if (m_osiParameters)
                                    m_setOsiConnectionParameters ();
                            }

                            IedConnection_connectAsync (m_connection, &error,
                                                        m_serverIp.c_str (),
                                                        m_tcpPort);
                            if (error == IED_ERROR_OK)
                            {
                                Iec61850Utility::log_info (
                                    "Connecting to %s:%d", m_serverIp.c_str (),
                                    m_tcpPort);
                            }
                            else
                            {
                                Iec61850Utility::log_error (
                                    "Failed to connect to %s:%d",
                                    m_serverIp.c_str (), m_tcpPort);
                                {
                                    std::lock_guard<std::mutex> lock (
                                        m_conLock);
                                    m_connectionState = CON_STATE_FATAL_ERROR;
                                }
                            }
                        }
                        else
                        {
                            {
                                std::lock_guard<std::mutex> lock (m_conLock);
                                m_connectionState = CON_STATE_FATAL_ERROR;
                            }
                            Iec61850Utility::log_error (
                                "Fatal configuration error");
                        }
                    }
                    break;

                    case CON_STATE_CONNECTING:
                    {
                        {
                            std::lock_guard<std::mutex> lock (m_conLock);
                            if (m_connection == nullptr)
                            {
                                /* Disconnected meanwhile: start over. */
                                m_connectionState = CON_STATE_IDLE;
                                break;
                            }
                            newState = IedConnection_getState (m_connection);
                        }
                        if (newState == IED_STATE_CONNECTED)
                        {
                            {
                                std::lock_guard<std::mutex> lock (m_conLock);
                                if (m_connection == nullptr || !m_connect)
                                {
                                    m_connectionState = CON_STATE_IDLE;
                                    break;
                                }
                                m_setVarSpecs ();
                                m_initialiseControlObjects ();
                                m_configDatasets ();
                                m_configRcb ();
                                /* Only CONNECTED if the connection still
                                 * exists and is still wanted. */
                                if (m_connection == nullptr || !m_connect)
                                {
                                    m_connectionState = CON_STATE_IDLE;
                                    break;
                                }
                                Iec61850Utility::log_info (
                                    "Connected to %s:%d", m_serverIp.c_str (),
                                    m_tcpPort);
                                m_connectionState = CON_STATE_CONNECTED;
                                m_connecting = false;
                                m_connected = true;
                                m_client->firstTimeConnect = false;
                            }
                        }
                        else if (getMonotonicTimeInMs ()
                                 > m_delayExpirationTime)
                        {
                            std::lock_guard<std::mutex> lock (m_conLock);
                            Iec61850Utility::log_warn (
                                "Timeout while connecting %d", m_tcpPort);
                            m_disconnectLocked ();   // lock already held
                        }
                    }
                        break;

                    case CON_STATE_CONNECTED: {
                        std::lock_guard<std::mutex> lock (m_conLock);
                        if (m_connection == nullptr)
                        {
                            m_connectionState = CON_STATE_IDLE;
                            break;
                        }
                        newState = IedConnection_getState (m_connection);
                        if (newState != IED_STATE_CONNECTED)
                        {
                            cleanUp ();
                            m_connectionState = CON_STATE_IDLE;
                        }
                        else
                        {
                            executePeriodicTasks ();
                        }
                    }
                    break;

                    case CON_STATE_CLOSED: {
                        std::lock_guard<std::mutex> lock (m_conLock);
                        m_delayExpirationTime
                            = getMonotonicTimeInMs () + 10000;
                        m_connectionState = CON_STATE_WAIT_FOR_RECONNECT;
                    }
                    break;

                    case CON_STATE_WAIT_FOR_RECONNECT: {
                        std::lock_guard<std::mutex> lock (m_conLock);
                        if (getMonotonicTimeInMs () >= m_delayExpirationTime)
                        {
                            m_connectionState = CON_STATE_IDLE;
                        }
                    }
                    break;

                    case CON_STATE_FATAL_ERROR:
                        break;
                    }
                }
            }

            Thread_sleep (50);
        }
        {
            std::lock_guard<std::mutex> lock (m_conLock);
            cleanUp ();
        }
    }
    catch (const std::exception& e)
    {
        Iec61850Utility::log_error ("Exception caught in _conThread: %s",
                                    e.what ());
    }
}

void
IEC61850ClientConnection::sendActCon (
    const IEC61850ClientConnection::ControlObjectStruct* cos)
{
    m_client->sendCommandAck (cos->label, cos->mode, false);
}

void
IEC61850ClientConnection::sendActTerm (
    const IEC61850ClientConnection::ControlObjectStruct* cos)
{
    m_client->sendCommandAck (cos->label, cos->mode, true);
}

/* Short, stable name for an IedClientError, sent upstream with the
 * control acknowledgement so the operator sees why the IED refused. */
static std::string
iedClientErrorName (IedClientError err)
{
    switch (err)
    {
    case IED_ERROR_OK: return "OK";
    case IED_ERROR_NOT_CONNECTED: return "NOT_CONNECTED";
    case IED_ERROR_CONNECTION_LOST: return "CONNECTION_LOST";
    case IED_ERROR_SERVICE_NOT_SUPPORTED: return "SERVICE_NOT_SUPPORTED";
    case IED_ERROR_CONNECTION_REJECTED: return "CONNECTION_REJECTED";
    case IED_ERROR_OUTSTANDING_CALL_LIMIT_REACHED: return "OUTSTANDING_CALL_LIMIT_REACHED";
    case IED_ERROR_USER_PROVIDED_INVALID_ARGUMENT: return "INVALID_ARGUMENT";
    case IED_ERROR_OBJECT_REFERENCE_INVALID: return "OBJECT_REFERENCE_INVALID";
    case IED_ERROR_UNEXPECTED_VALUE_RECEIVED: return "UNEXPECTED_VALUE_RECEIVED";
    case IED_ERROR_TIMEOUT: return "TIMEOUT";
    case IED_ERROR_ACCESS_DENIED: return "ACCESS_DENIED";
    case IED_ERROR_OBJECT_DOES_NOT_EXIST: return "OBJECT_DOES_NOT_EXIST";
    case IED_ERROR_OBJECT_EXISTS: return "OBJECT_EXISTS";
    case IED_ERROR_OBJECT_ACCESS_UNSUPPORTED: return "OBJECT_ACCESS_UNSUPPORTED";
    case IED_ERROR_TYPE_INCONSISTENT: return "TYPE_INCONSISTENT";
    case IED_ERROR_TEMPORARILY_UNAVAILABLE: return "TEMPORARILY_UNAVAILABLE";
    case IED_ERROR_OBJECT_UNDEFINED: return "OBJECT_UNDEFINED";
    case IED_ERROR_INVALID_ADDRESS: return "INVALID_ADDRESS";
    case IED_ERROR_HARDWARE_FAULT: return "HARDWARE_FAULT";
    case IED_ERROR_TYPE_UNSUPPORTED: return "TYPE_UNSUPPORTED";
    case IED_ERROR_OBJECT_ATTRIBUTE_INCONSISTENT: return "OBJECT_ATTRIBUTE_INCONSISTENT";
    case IED_ERROR_OBJECT_VALUE_INVALID: return "OBJECT_VALUE_INVALID";
    case IED_ERROR_OBJECT_INVALIDATED: return "OBJECT_INVALIDATED";
    default: return "IED_ERROR_" + std::to_string ((int)err);
    }
}

bool
IEC61850ClientConnection::operate (const std::string& objRef,
                                   DatapointValue value,
                                   const ControlParams* params)
{
    auto it = m_controlObjects.find (objRef);

    if (it == m_controlObjects.end ())
    {
        Iec61850Utility::log_error ("Control object with objRef %s not found",
                                    objRef.c_str ());
        return false;
    }

    ControlObjectStruct* co = it->second;

    MmsValue* mmsValue = co->value;

    MmsType type = MmsValue_getType (mmsValue);

    switch (type)
    {
    case MMS_BOOLEAN:
        MmsValue_setBoolean (mmsValue, value.toInt ());
        break;
    case MMS_INTEGER:
        MmsValue_setInt32 (mmsValue, (int)value.toInt ());
        break;
    case MMS_BIT_STRING: {
        uint32_t bitStringValue = 0;
        std::string strVal = value.toStringValue ();
        if (strVal == "stop")
            bitStringValue = 0;
        else if (strVal == "lower")
            bitStringValue = 1;
        else if (strVal == "higher")
            bitStringValue = 2;
        else if (strVal == "reserved")
            bitStringValue = 3;
        MmsValue_setBitStringFromInteger (mmsValue, bitStringValue);
        break;
    }
    case MMS_FLOAT:
        MmsValue_setFloat (mmsValue, (float)value.toDouble ());
        break;
    default:
        Iec61850Utility::log_error ("Invalid mms value type");
        return false;
    }
    /* Control parameters from the caller, applied before the operate. */
    if (params)
    {
        if (params->hasOrigin)
            ControlObjectClient_setOrigin (co->client,
                                           params->orIdent.c_str (),
                                           params->orCat);
        if (params->hasInterlockCheck)
            ControlObjectClient_setInterlockCheck (co->client,
                                                   params->interlockCheck);
        if (params->hasSynchroCheck)
            ControlObjectClient_setSynchroCheck (co->client,
                                                 params->synchroCheck);
        if (params->hasTest)
            ControlObjectClient_setTestMode (co->client, params->test);
    }

    IedClientError error;

    auto connectionControlPair
        = new std::pair<IEC61850ClientConnection*, ControlObjectStruct*> (this,
                                                                          co);
    m_connControlPairs.push_back (connectionControlPair);

    if (co->mode == CONTROL_MODEL_DIRECT_ENHANCED
        || co->mode == CONTROL_MODEL_SBO_ENHANCED)
    {
        ControlObjectClient_setCommandTerminationHandler (
            co->client, commandTerminationHandler, connectionControlPair);
    }

    /* Run the control synchronously so the IED's real answer decides the
     * result. The old async calls returned true as soon as the request was
     * queued and controlActionHandler ignored success == false, so a
     * control the IED refused (ACCESS_DENIED, TYPE_INCONSISTENT, blocked...)
     * was reported upstream as "operated" and nothing was logged. */
    const char* step = "Operate";
    bool ok = false;

    switch (co->mode)
    {
    case CONTROL_MODEL_DIRECT_ENHANCED:
    case CONTROL_MODEL_DIRECT_NORMAL:
        co->state = CONTROL_WAIT_FOR_ACT_CON;
        ok = ControlObjectClient_operate (co->client, mmsValue, 0);
        break;
    case CONTROL_MODEL_SBO_NORMAL:
        co->state = CONTROL_WAIT_FOR_SELECT;
        step = "Select";
        ok = ControlObjectClient_select (co->client);
        if (ok)
        {
            step = "Operate";
            ok = ControlObjectClient_operate (co->client, mmsValue, 0);
        }
        break;
    case CONTROL_MODEL_SBO_ENHANCED:
        co->state = CONTROL_WAIT_FOR_SELECT_WITH_VALUE;
        step = "SelectWithValue";
        ok = ControlObjectClient_selectWithValue (co->client, mmsValue);
        if (ok)
        {
            step = "Operate";
            ok = ControlObjectClient_operate (co->client, mmsValue, 0);
        }
        break;
    case CONTROL_MODEL_STATUS_ONLY:
        Iec61850Utility::log_error ("Control %s rejected: %s is status-only",
                                    co->label.c_str (), objRef.c_str ());
        return false;
    }

    if (!ok)
    {
        co->state = CONTROL_IDLE;
        error = ControlObjectClient_getLastError (co->client);
        LastApplError lastApplError
            = ControlObjectClient_getLastApplError (co->client);
        m_client->logIedClientError (
            error, std::string ("Control ") + co->label + " (" + objRef
                       + ") " + step + " rejected by IED");
        if (lastApplError.addCause != ADD_CAUSE_UNKNOWN)
            logControlErrors (lastApplError.addCause, lastApplError.error,
                              objRef);
        m_client->sendCommandAck (co->label, co->mode, false, false,
                                  std::string (step) + ": "
                                      + iedClientErrorName (error),
                                  (int)lastApplError.addCause);
        return false;
    }

    Iec61850Utility::log_info ("Control %s (%s) operated by IED",
                               co->label.c_str (), objRef.c_str ());

    if (co->mode == CONTROL_MODEL_SBO_ENHANCED
        || co->mode == CONTROL_MODEL_DIRECT_ENHANCED)
    {
        co->state = CONTROL_WAIT_FOR_ACT_TERM;
    }
    else
    {
        co->state = CONTROL_IDLE;
    }
    sendActCon (co);

    return true;
}

void
IEC61850ClientConnection::writeHandler (uint32_t invokeId, void* parameter,
                                        IedClientError err)
{
    auto pair = (std::pair<IEC61850ClientConnection*, MmsValue*>*)parameter;

    MmsValue* value = (MmsValue*)(pair->second);
    char valueBuffer[30];
    MmsValue_printToBuffer (value, valueBuffer, 30);

    Iec61850Utility::log_debug ("Write data handler called - Value: %s",
                                valueBuffer);

    if (err != IED_ERROR_OK)
    {
        pair->first->m_client->logIedClientError (
            err, "Write data (Value = " + std::string (valueBuffer) + ")");
    }

    if (value)
    {
        MmsValue_delete (value);
    };

    delete pair;
}

int
IEC61850ClientConnection::triggerGI ()
{
    if (!m_connected || m_connection == nullptr)
    {
        Iec61850Utility::log_warn ("GI requested but the IED is not connected");
        return 0;
    }

    int accepted = 0;
    for (const auto& pair : m_config->getReportSubscriptions ())
    {
        IedClientError error;
        const std::string& rcbRef = pair.second->rcbRef;

        IedConnection_triggerGIReport (m_connection, &error, rcbRef.c_str ());

        if (error == IED_ERROR_OK)
        {
            accepted++;
            Iec61850Utility::log_info ("GI triggered on %s", rcbRef.c_str ());
        }
        else
        {
            m_client->logIedClientError (error, "Trigger GI " + rcbRef);
        }
    }
    return accepted;
}

bool
IEC61850ClientConnection::writeValue (Datapoint* operation,
                                      const std::string& objRef,
                                      DatapointValue value, CDCTYPE type)
{
    IedClientError err;
    MmsValue* mmsValue;
    std::string attribute;
    switch (type)
    {
    case SPG: {
        attribute = ".setVal";
        mmsValue = MmsValue_newBoolean (value.toInt ());
        Iec61850Utility::log_debug ("Write value %s %d", objRef.c_str (),
                                    value.toInt ());
        break;
    }
    case ING: {
        attribute = ".setVal";
        mmsValue = MmsValue_newIntegerFromInt32 ((int)value.toInt ());
        Iec61850Utility::log_debug ("Write value %s %d", objRef.c_str (),
                                    value.toInt ());
        break;
    }
    case ASG: {
        attribute = ".setMag.f";
        mmsValue = MmsValue_newFloat ((float)value.toDouble ());
        Iec61850Utility::log_debug ("Write value %s %f", objRef.c_str (),
                                    (float)value.toDouble ());
        break;
    }
    default: {
        Iec61850Utility::log_error ("Invalid data type for writing data - %d",
                                    type);
        return false;
    }
    }

    auto parameter
        = new std::pair<IEC61850ClientConnection*, MmsValue*> (this, mmsValue);

    IedConnection_writeObjectAsync (
        m_connection, &err, (objRef + attribute).c_str (), IEC61850_FC_SP,
        mmsValue, writeHandler, parameter);

    delete operation;

    return err == IED_ERROR_OK;
}
