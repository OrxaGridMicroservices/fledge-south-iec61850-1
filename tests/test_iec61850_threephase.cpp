/* Three-phase (WYE / CMV) analog points: "phsA.cVal.mag.f" style attribute
 * paths nest three levels below the data object. processAnalogType used to
 * look only one level deep and dropped every sample with "No analog value
 * found" / "No mag found". These tests serve a real WYE model from libiec61850
 * and check that EVERY phase (phsA/phsB/phsC) of both A and PhV decodes, mag
 * and ang, each with its own distinct value so a phase mix-up would show:
 *   - polled,
 *   - reported as whole-object dataset members   ("MMXU1.PhV[MX]"),
 *   - reported as sub-object dataset members     ("MMXU1.A.phsA[MX]", the way
 *     the R112 METER dataset lists them).
 * The shallow shapes that already worked ("mag.f", "instMag.f") are checked
 * too, so the fix cannot silently regress them. */

#include "libiec61850/iec61850_dynamic_model.h"
#include "libiec61850/iec61850_server.h"
#include "libiec61850/iec61850_cdc.h"
#include <config_category.h>
#include <gtest/gtest.h>
#include <iec61850.hpp>
#include <plugin_api.h>
#include <string.h>

#include <libiec61850/hal_thread.h>
#include <map>
#include <string>
#include <utility>
#include <vector>

using namespace std;

namespace
{
const char* const OBJECTS[] = { "A", "PhV" };
const char* const PHASES[] = { "phsA", "phsB", "phsC" };
const char* const PARTS[] = { "mag", "ang" };

struct PointDef
{
    string label;  // TM<n>
    string objRef; // IED1MEAS/MMXU1.<obj>.<phs>.cVal.<part>.f
    float base;    // distinct value per point
};

// 12 three-phase points + the shallow TotW points.
vector<PointDef>
makePoints ()
{
    vector<PointDef> pts;
    int n = 0;
    for (const char* obj : OBJECTS)
        for (const char* phs : PHASES)
            for (const char* part : PARTS)
            {
                n++;
                pts.push_back ({ "TM" + to_string (n),
                                 string ("IED1MEAS/MMXU1.") + obj + "." + phs
                                     + ".cVal." + part + ".f",
                                 10.0f * n + 0.25f });
            }
    pts.push_back ({ "TM" + to_string (n + 1), "IED1MEAS/MMXU1.TotW.mag.f",
                     7.5f });
    pts.push_back ({ "TM" + to_string (n + 2), "IED1MEAS/MMXU1.TotW.instMag.f",
                     8.5f });
    return pts;
}

string
exchangedData (const vector<PointDef>& pts)
{
    string j = "{\"exchanged_data\":{\"datapoints\":[";
    for (size_t i = 0; i < pts.size (); i++)
    {
        if (i)
            j += ",";
        j += "{\"pivot_id\":\"" + pts[i].label + "\",\"label\":\""
             + pts[i].label + "\",\"protocols\":[{\"name\":\"iec61850\","
             + "\"objref\":\"" + pts[i].objRef + "\",\"cdc\":\"MvTyp\"}]}";
    }
    return j + "]}}";
}

const string TRANSPORT
    = "\"transport_layer\":{\"ied_name\":\"IED1\",\"connections\":[{"
      "\"ip_addr\":\"127.0.0.1\",\"port\":10003}],\"tls\":false}";

string
pollProtocolConfig ()
{
    return "{\"protocol_stack\":{\"name\":\"iec61850client\",\"version\":"
           "\"0.0.1\","
           + TRANSPORT
           + ",\"application_layer\":{\"polling_interval\":100,"
             "\"datasets\":[]}}}";
}

/* Report mode. A is listed per phase (sub-object members, R112 style), PhV
 * as one whole-object member, TotW as a whole object. */
string
reportProtocolConfig ()
{
    return "{\"protocol_stack\":{\"name\":\"iec61850client\",\"version\":"
           "\"0.0.1\","
           + TRANSPORT
           + ",\"application_layer\":{\"polling_interval\":0,\"datasets\":[{"
             "\"dataset_ref\":\"IED1MEAS/LLN0.Meter\",\"entries\":["
             "\"IED1MEAS/MMXU1.A.phsA[MX]\","
             "\"IED1MEAS/MMXU1.A.phsB[MX]\","
             "\"IED1MEAS/MMXU1.A.phsC[MX]\","
             "\"IED1MEAS/MMXU1.PhV[MX]\","
             "\"IED1MEAS/MMXU1.TotW[MX]\"],\"dynamic\":true}],"
             "\"report_subscriptions\":[{\"rcb_ref\":"
             "\"IED1MEAS/LLN0.RP.MeterRCB01\",\"dataset_ref\":"
             "\"IED1MEAS/LLN0.Meter\",\"trgops\":[\"dchg\",\"qchg\"],"
             "\"gi\":false}]}}}";
}

const string TLS_CONF
    = "{\"tls_conf\":{\"private_key\":\"server-key.pem\",\"own_cert\":"
      "\"server.cer\",\"ca_certs\":[{\"cert_file\":\"root.cer\"}]}}";
} // namespace

class ThreePhaseTest : public testing::Test
{
  protected:
    IEC61850* iec61850 = nullptr;
    // asset name -> every float found in the readings received for it
    std::map<std::string, std::vector<double> > seen;

    void
    SetUp () override
    {
        iec61850 = new IEC61850 ();
        iec61850->registerIngest (this, ingestCallback);
    }

    static void
    collectFloats (Datapoint* dp, std::vector<double>& out)
    {
        DatapointValue& v = dp->getData ();
        if (v.getType () == DatapointValue::T_FLOAT)
            out.push_back (v.toDouble ());
        else if (v.getType () == DatapointValue::T_DP_DICT)
            for (Datapoint* child : *v.getDpVec ())
                collectFloats (child, out);
    }

    static void
    ingestCallback (void* parameter, Reading reading)
    {
        auto self = (ThreePhaseTest*)parameter;
        for (Datapoint* dp : reading.getReadingData ())
            collectFloats (dp, self->seen[reading.getAssetName ()]);
    }

    bool
    sawValue (const std::string& asset, double expected)
    {
        auto it = seen.find (asset);
        if (it == seen.end ())
            return false;
        for (double d : it->second)
            if (d > expected - 0.01 && d < expected + 0.01)
                return true;
        return false;
    }
};

static IedModel*
createThreePhaseModel (bool withRcb)
{
    IedModel* model = IedModel_create ("IED1");
    LogicalDevice* ld = LogicalDevice_create ("MEAS", model);
    LogicalNode* lln0 = LogicalNode_create ("LLN0", ld);
    if (withRcb)
        ReportControlBlock_create (
            "MeterRCB01", lln0, "Meter", false, NULL, 1,
            TRG_OPT_DATA_CHANGED | TRG_OPT_QUALITY_CHANGED | TRG_OPT_GI,
            RPT_OPT_SEQ_NUM | RPT_OPT_TIME_STAMP | RPT_OPT_REASON_FOR_INCLUSION
                | RPT_OPT_DATA_SET | RPT_OPT_DATA_REFERENCE
                | RPT_OPT_ENTRY_ID | RPT_OPT_CONF_REV,
            50, 1000);
    LogicalNode* mmxu = LogicalNode_create ("MMXU1", ld);
    CDC_MV_create ("TotW", (ModelNode*)mmxu, CDC_OPTION_INST_MAG, false);
    CDC_WYE_create ("A", (ModelNode*)mmxu,
                    CDC_OPTION_PHASES_ABC | CDC_OPTION_AC_CLC_O);
    CDC_WYE_create ("PhV", (ModelNode*)mmxu,
                    CDC_OPTION_PHASES_ABC | CDC_OPTION_AC_CLC_O);
    return model;
}

// Write every point's value (base + offset) into the server model.
static void
writeValues (IedServer server, IedModel* model,
             const vector<PointDef>& pts, float offset)
{
    IedServer_lockDataModel (server);
    for (const PointDef& p : pts)
    {
        ModelNode* node
            = IedModel_getModelNodeByObjectReference (model, p.objRef.c_str ());
        if (!node)
        {
            ADD_FAILURE () << "model node missing: " << p.objRef;
            continue;
        }
        IedServer_updateFloatAttributeValue (server, (DataAttribute*)node,
                                             p.base + offset);
    }
    IedServer_unlockDataModel (server);
}

static void
stopAll (IEC61850* iec61850, IedServer server, IedModel* model)
{
    iec61850->stop ();
    delete iec61850;
    IedServer_stop (server);
    IedServer_destroy (server);
    IedModel_destroy (model);
}

TEST_F (ThreePhaseTest, PolledAllPhasesDecode)
{
    vector<PointDef> pts = makePoints ();
    iec61850->setJsonConfig (pollProtocolConfig (), exchangedData (pts),
                             TLS_CONF);

    IedModel* model = createThreePhaseModel (false);
    IedServer server = IedServer_create (model);
    IedServer_start (server, 10003);
    writeValues (server, model, pts, 0.0f);
    Thread_sleep (1000); // let the listener settle before the client dials
    iec61850->start ();

    auto start = std::chrono::high_resolution_clock::now ();
    for (;;)
    {
        bool all = true;
        for (const PointDef& p : pts)
            all = all && sawValue (p.label, p.base);
        if (all
            || std::chrono::high_resolution_clock::now () - start
                   > std::chrono::seconds (10))
            break;
        Thread_sleep (50);
    }

    for (const PointDef& p : pts)
        EXPECT_TRUE (sawValue (p.label, p.base))
            << p.objRef << " not decoded (polled)";

    stopAll (iec61850, server, model);
}

TEST_F (ThreePhaseTest, ReportedAllPhasesDecode)
{
    vector<PointDef> pts = makePoints ();
    // TotW.instMag is not a dataset member, so it is not reported here.
    pts.pop_back ();
    iec61850->setJsonConfig (reportProtocolConfig (), exchangedData (pts),
                             TLS_CONF);

    IedModel* model = createThreePhaseModel (true);
    IedServer server = IedServer_create (model);
    IedServer_start (server, 10003);
    Thread_sleep (1000); // let the listener settle before the client dials
    iec61850->start ();
    // The client connects and enables the RCB in the background; its
    // internals are private, so just give it time.
    Thread_sleep (3000);

    // A report only fires on a change: keep nudging every value until each
    // point has been delivered (or time out).
    auto start = std::chrono::high_resolution_clock::now ();
    float bump = 0.0f;
    auto sawAny = [&] (const PointDef& p) {
        for (float b = 1.0f; b <= bump; b += 1.0f)
            if (sawValue (p.label, p.base + b))
                return true;
        return false;
    };
    for (;;)
    {
        bool all = true;
        for (const PointDef& p : pts)
            all = all && sawAny (p);
        if (all
            || std::chrono::high_resolution_clock::now () - start
                   > std::chrono::seconds (15))
            break;
        bump += 1.0f;
        writeValues (server, model, pts, bump);
        Thread_sleep (400);
    }

    for (const PointDef& p : pts)
        EXPECT_TRUE (sawAny (p)) << p.objRef << " not decoded (reported)";

    stopAll (iec61850, server, model);
}
