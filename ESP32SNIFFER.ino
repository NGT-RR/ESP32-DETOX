#include <WiFi.h>
#include "esp_wifi.h"

#define FIRST_CH          1
#define LAST_CH           13
#define DEFAULT_DWELL_MS  250
#define ALERT_LED_PIN     2

portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;

struct Stats {
  uint32_t total, mgmt, data;
  uint32_t beacon, probeReq, probeResp, auth, assocReq, action, deauth, disassoc;
  int32_t  rssiSum;
  int8_t   rssiMin, rssiMax;
};

Stats st;
uint8_t  currentChannel = FIRST_CH;
uint32_t dwellMs = DEFAULT_DWELL_MS;
bool     parked = false;
uint32_t dwellStart = 0;
uint32_t seq = 0;

// ---- Baseline anomaly detector ----
float   baseline[14]     = {0};
bool    warmedUp[14]     = {false};
uint8_t alertStreak[14]  = {0};
const float ALPHA              = 0.1;
const float ALERT_MULT         = 5.0;
const float ALERT_MARGIN       = 3.0;
const float MIN_DEAUTH_TO_CONSIDER = 4.0;

// ---- Gap-fill model for channel 6 (trained offline on ch6_features data) ----
const float GF_INTERCEPT  = -1.7578;
const float GF_CH5_BEACON = 0.3104;
const float GF_CH5_TOTAL  = 0.1596;
const float GF_CH7_TOTAL  = 0.2856;
const float GF_CH9_TOTAL  = 0.2561;
const float GF_CH4_TOTAL  = 0.0935;
const float GF_CH3_TOTAL  = 0.0127;

float lastTotal[14]  = {0};
float lastBeacon[14] = {0};

void resetStats(Stats &s) {
  memset(&s, 0, sizeof(s));
  s.rssiMin = 127;
  s.rssiMax = -128;
}

void sniffer(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type == WIFI_PKT_MISC) return;

  const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
  const uint8_t *p = pkt->payload;
  int8_t rssi = pkt->rx_ctrl.rssi;
  uint8_t fcType    = (p[0] >> 2) & 0x03;   // 0 mgmt, 1 ctrl, 2 data
  uint8_t fcSubtype = (p[0] >> 4) & 0x0F;

  portENTER_CRITICAL(&mux);
  st.total++;
  st.rssiSum += rssi;
  if (rssi < st.rssiMin) st.rssiMin = rssi;
  if (rssi > st.rssiMax) st.rssiMax = rssi;

  if (fcType == 0) {
    st.mgmt++;
    if (fcSubtype == 8)  st.beacon++;
    if (fcSubtype == 4)  st.probeReq++;
    if (fcSubtype == 5)  st.probeResp++;
    if (fcSubtype == 11) st.auth++;
    if (fcSubtype == 0 || fcSubtype == 2) st.assocReq++;
    if (fcSubtype == 13) st.action++;
    if (fcSubtype == 12) st.deauth++;
    if (fcSubtype == 10) st.disassoc++;
  } else if (fcType == 2) {
    st.data++;
  }
  portEXIT_CRITICAL(&mux);
}

void setChannel(uint8_t ch) {
  esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
  currentChannel = ch;
}

void clearStats() {
  portENTER_CRITICAL(&mux);
  resetStats(st);
  portEXIT_CRITICAL(&mux);
  dwellStart = millis();
}

// Commands (end with newline):  d250 = dwell 250 ms | p6 = park on channel 6 | h = resume hopping
void handleSerial() {
  if (!Serial.available()) return;
  String cmd = Serial.readStringUntil('\n');
  cmd.trim();
  if (cmd.length() == 0) return;
  char c = cmd[0];
  int v = cmd.substring(1).toInt();

  if (c == 'd' && v >= 20 && v <= 5000) dwellMs = v;
  else if (c == 'p' && v >= FIRST_CH && v <= LAST_CH) { parked = true; setChannel(v); }
  else if (c == 'h') parked = false;
  clearStats();
}

void setup() {
  Serial.begin(115200);
  Serial.setTimeout(20);
  delay(500);

  pinMode(ALERT_LED_PIN, OUTPUT);

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  wifi_country_t country = {};
  memcpy(country.cc, "IN", 2);
  country.schan = 1;
  country.nchan = 13;
  country.max_tx_power = 20;
  country.policy = WIFI_COUNTRY_POLICY_MANUAL;
  esp_wifi_set_country(&country);

  wifi_promiscuous_filter_t filt;
  filt.filter_mask = WIFI_PROMIS_FILTER_MASK_ALL;
  esp_wifi_set_promiscuous_filter(&filt);
  esp_wifi_set_promiscuous_rx_cb(&sniffer);
  esp_wifi_set_promiscuous(true);
  setChannel(FIRST_CH);

  clearStats();
  Serial.println("seq,ms,channel,dwell_ms,total,mgmt,data,beacon,probe_req,probe_resp,auth,assoc_req,action,deauth,disassoc,rssi_avg,rssi_min,rssi_max");
}

void loop() {
  handleSerial();

  uint32_t now = millis();
  if (now - dwellStart < dwellMs) return;

  // Snapshot and reset immediately, then hop, then print (keeps timing tight)
  Stats s;
  portENTER_CRITICAL(&mux);
  s = st;
  resetStats(st);
  portEXIT_CRITICAL(&mux);

  uint8_t doneChannel = currentChannel;
  uint32_t actual = now - dwellStart;

  if (!parked) setChannel(currentChannel >= LAST_CH ? FIRST_CH : currentChannel + 1);
  dwellStart = millis();

  int avg = s.total ? (int)(s.rssiSum / (int32_t)s.total) : 0;
  int mn  = s.total ? s.rssiMin : 0;
  int mx  = s.total ? s.rssiMax : 0;

  // ---- Baseline anomaly detector ----
  uint32_t combined = s.deauth + s.disassoc;
  bool rawAlert = warmedUp[doneChannel]
                  && (combined >= MIN_DEAUTH_TO_CONSIDER)
                  && (combined > baseline[doneChannel] * ALERT_MULT + ALERT_MARGIN);

  alertStreak[doneChannel] = rawAlert ? alertStreak[doneChannel] + 1 : 0;
  bool alert = alertStreak[doneChannel] >= 1;

  if (alert) {
    digitalWrite(ALERT_LED_PIN, HIGH);
    Serial.printf("** ALERT ch%u: combined=%lu baseline=%.2f streak=%u **\n",
                  doneChannel, (unsigned long)combined, baseline[doneChannel], alertStreak[doneChannel]);
  } else {
    digitalWrite(ALERT_LED_PIN, LOW);
  }

  baseline[doneChannel] = warmedUp[doneChannel]
                           ? (ALPHA * combined + (1 - ALPHA) * baseline[doneChannel])
                           : (float)combined;
  warmedUp[doneChannel] = true;

  // ---- Gap-fill model: update memory, then predict+check when we land on ch6 ----
  lastTotal[doneChannel]  = (float)s.total;
  lastBeacon[doneChannel] = (float)s.beacon;

  if (doneChannel == 6) {
    float predicted = GF_INTERCEPT
                     + GF_CH5_BEACON * lastBeacon[5]
                     + GF_CH5_TOTAL  * lastTotal[5]
                     + GF_CH7_TOTAL  * lastTotal[7]
                     + GF_CH9_TOTAL  * lastTotal[9]
                     + GF_CH4_TOTAL  * lastTotal[4]
                     + GF_CH3_TOTAL  * lastTotal[3];
    if (predicted < 0) predicted = 0;

    float actualTotal = (float)s.total;
    float error = fabs(actualTotal - predicted);

    Serial.printf("** GAPFILL ch6: predicted=%.1f actual=%.1f error=%.1f **\n",
                  predicted, actualTotal, error);
  }

  // ---- Normal CSV data line ----
  Serial.printf("%lu,%lu,%u,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%d,%d,%d\n",
                (unsigned long)seq++, (unsigned long)now, doneChannel, (unsigned long)actual,
                (unsigned long)s.total, (unsigned long)s.mgmt, (unsigned long)s.data,
                (unsigned long)s.beacon, (unsigned long)s.probeReq, (unsigned long)s.probeResp,
                (unsigned long)s.auth, (unsigned long)s.assocReq, (unsigned long)s.action,
                (unsigned long)s.deauth, (unsigned long)s.disassoc,
                avg, mn, mx);
}