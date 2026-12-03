
#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>
#include "esp_wifi.h"
#include "esp_netif.h"

const char* AP_SSID = "Free_WiFi";          // decoy network name (open, no password)
const byte  DNS_PORT = 53;
IPAddress   apIP(192, 168, 4, 1);

DNSServer dnsServer;
WebServer server(80);

String lastMac = "--:--:--:--:--:--";       // most recent device that joined

String macToStr(const uint8_t* m) {
  char b[18];
  sprintf(b, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
  return String(b);
}

// Map a client IP (the device viewing the page) to its MAC, from the AP station list.
String macForIP(IPAddress ip) {
  wifi_sta_list_t staList;
  esp_netif_sta_list_t netList;
  if (esp_wifi_ap_get_sta_list(&staList) != ESP_OK) return "";
  if (esp_netif_get_sta_list(&staList, &netList) != ESP_OK) return "";
  for (int i = 0; i < netList.num; i++) {
    if (IPAddress(netList.sta[i].ip.addr) == ip)
      return macToStr(netList.sta[i].mac);
  }
  return "";
}

// Fires the moment a device associates to the decoy AP -> honeypot log
void onStaConnect(WiFiEvent_t e, WiFiEventInfo_t info) {
  lastMac = macToStr(info.wifi_ap_staconnected.mac);
  Serial.print("[JOIN] MAC=");
  Serial.print(lastMac);
  Serial.print("  millis=");
  Serial.println(millis());
}

void onStaDisconnect(WiFiEvent_t e, WiFiEventInfo_t info) {
  Serial.print("[LEAVE] MAC=");
  Serial.println(macToStr(info.wifi_ap_stadisconnected.mac));
}

// The page the captive portal shows
void handleRoot() {
  IPAddress clientIP = server.client().remoteIP();
  String mac = macForIP(clientIP);
  if (mac == "") mac = lastMac;              // fallback to most recent join

  String page =
    "<!DOCTYPE html><html><head><meta charset='utf-8'>"
    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<title>Security Alert</title><style>"
    "body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#120505;color:#f3e8e8;"
    "text-align:center;margin:0;padding:34px 16px}"
    ".card{background:#1e0a0a;max-width:440px;margin:auto;padding:28px 22px;border-radius:16px;"
    "border:1px solid #5a1a1a;box-shadow:0 10px 36px rgba(0,0,0,.55)}"
    ".skull{font-size:52px;margin:2px 0 6px}"
    "h1{margin:0;color:#ff4d4d;font-size:30px;letter-spacing:1px}"
    ".sub{color:#e7b7b7;font-size:14px;margin:12px 0 4px;line-height:1.5}"
    ".lbl{color:#c98b8b;font-size:13px;margin-top:18px}"
    ".mac{font-size:24px;font-weight:700;color:#ffb84d;letter-spacing:1px;margin:6px 0 2px;"
    "font-family:monospace}"
    ".ip{color:#b48a8a;font-size:13px}"
    ".note{color:#8a6a6a;font-size:11px;margin-top:22px;line-height:1.5;border-top:1px solid #3a1616;"
    "padding-top:14px}"
    "</style></head><body><div class='card'>"
    "<div class='skull'>&#9760;</div>"
    "<h1>YOU'VE BEEN HACKED</h1>"
    "<div class='sub'>You joined an open Wi-Fi network you don't control. "
    "On a real rogue hotspot, an attacker could now intercept your traffic.</div>"
    "<div class='lbl'>We already captured your device:</div>"
    "<div class='mac'>" + mac + "</div>"
    "<div class='ip'>IP: " + clientIP.toString() + "</div>"
    "<div class='note'>This is a <b>security-awareness demonstration</b> on a test network for a "
    "college project. Nothing was stored or misused &mdash; it shows why you should never trust "
    "unknown open Wi-Fi. (Phones may present a randomised MAC per network.)</div>"
    "</div></body></html>";

  server.send(200, "text/html", page);
}

void setup() {
  Serial.begin(115200);
  delay(200);

  WiFi.onEvent(onStaConnect,   ARDUINO_EVENT_WIFI_AP_STACONNECTED);
  WiFi.onEvent(onStaDisconnect,ARDUINO_EVENT_WIFI_AP_STADISCONNECTED);

  WiFi.mode(WIFI_AP);
  WiFi.softAPConfig(apIP, apIP, IPAddress(255, 255, 255, 0));
  WiFi.softAP(AP_SSID);                       // OPEN network (no password arg)

  // Captive portal: send every DNS lookup to us, and serve the page for every URL.
  dnsServer.start(DNS_PORT, "*", apIP);
  server.on("/", handleRoot);
  server.onNotFound(handleRoot);              // probe URLs -> portal page triggers the pop-up
  server.begin();

  Serial.println("Honeypot AP up: " + String(AP_SSID) + "  (" + apIP.toString() + ")");
}

void loop() {
  dnsServer.processNextRequest();
  server.handleClient();
}