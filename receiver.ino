#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <Crypto.h>
#include <AES.h>
#include <CTR.h>
#include <mbedtls/gcm.h>
#include "chacha20poly1305.h"
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "secrets.h"
#include "ascon128a.h"

// mqtt client
WiFiClientSecure wifi_client;
PubSubClient     mqtt(wifi_client);

static char     plainBuf[2500];
static uint32_t last_msg_id = 0;   // for replay detection

// frames
static const int GCM_NONCE_LEN   = 12;
static const int GCM_TAG_LEN     = 16;
static const int CHA_NONCE_LEN   = 12;
static const int CHA_TAG_LEN     = 16;
static const int ASCON_NONCE_LEN = 16;
static const int ASCON_TAG_LEN   = 16;

//Metadata publish helper
static void publishMetaRx(
    uint32_t msg_id, int enc, const char *algorithm,
    unsigned int bytes, unsigned long dec_time_us,
    int replay, int auth_fail,
    uint32_t heap_before, uint32_t heap_after, uint32_t heap_min)
{
    char meta[512];
    snprintf(meta, sizeof(meta),
        "{"
          "\"side\":\"rx\","
          "\"msg_id\":%lu,"
          "\"ts_ms\":%lu,"
          "\"enc\":%d,"
          "\"algorithm\":\"%s\","
          "\"bytes\":%u,"
          "\"dec_time_us\":%lu,"
          "\"replay\":%d,"
          "\"auth_fail\":%d,"
          "\"heap_before\":%lu,"
          "\"heap_after\":%lu,"
          "\"heap_min\":%lu"
        "}",
        (unsigned long)msg_id,
        (unsigned long)millis(),
        enc, algorithm,
        bytes,
        (unsigned long)dec_time_us,
        replay, auth_fail,
        (unsigned long)heap_before,
        (unsigned long)heap_after,
        (unsigned long)heap_min);

    mqtt.publish(TOPIC_META_RX, meta);
}

// Extract msg_id from decrypted plaintext ("MSG:NNN;TS:...")
static bool extractMsgId(const char *s, uint32_t &outId) {
    const char *p = strstr(s, "MSG:");
    if (!p) return false;
    p += 4;
    char *end = nullptr;
    unsigned long v = strtoul(p, &end, 10);
    if (end == p) return false;
    outId = (uint32_t)v;
    return true;
}

// AES-GCM decrypt+verify
static bool gcm_decrypt_verify(
    const uint8_t *key,   size_t key_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *ct,    size_t ct_len,
    const uint8_t *tag,   size_t tag_len,
    uint8_t *pt_out)
{
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES,
                                 key, (unsigned)(key_len * 8));
    if (rc == 0)
        rc = mbedtls_gcm_auth_decrypt(&ctx, ct_len,
                                       nonce, nonce_len,
                                       nullptr, 0,
                                       tag, tag_len,
                                       ct, pt_out);
    mbedtls_gcm_free(&ctx);
    return rc == 0;
}

//ChaCha20-Poly1305 decrypt+verify
static bool chacha_decrypt_verify(
    const uint8_t  nonce[12],
    const uint8_t *ct,  size_t ct_len,
    const uint8_t  tag[16],
    uint8_t *pt_out)
{
    return chacha20poly1305_decrypt(CHACHA_KEY_256, nonce,
                                    ct, ct_len, tag, pt_out);
}

// MQTT message callback
static void onMessage(char *topic, byte *payload, unsigned int length) {
    if (length < 2) {
        Serial.printf("Recv: drop reason=too_short bytes=%u\n", length);
        return;
    }

    byte     flag         = payload[0];
    uint32_t msg_id       = 0;
    int      replay       = 0;
    int      auth_fail    = 0;
    unsigned long dec_us  = 0;

    uint32_t heap_before = ESP.getFreeHeap();
    
// Flag 1  –  AES-CTR
// Frame: [1][IV 16][ciphertext]
// 
    if (flag == 1) {
        if (length < 1 + 16 + 1) {
            Serial.printf("Recv: drop reason=short_ctr_frame bytes=%u\n", length);
            return;
        }
        byte iv[16];
        memcpy(iv, payload + 1, 16);
        const byte *cipher    = payload + 17;
        int         cipherLen = (int)length - 17;
        if (cipherLen >= (int)sizeof(plainBuf)) cipherLen = (int)sizeof(plainBuf) - 1;

        CTR<AES128> ctr;
        ctr.clear();
        ctr.setKey(AES_KEY_128, sizeof(AES_KEY_128));
        ctr.setIV(iv, sizeof(iv));

        unsigned long t0 = micros();
        ctr.decrypt((byte*)plainBuf, cipher, cipherLen);
        unsigned long t1 = micros();

        plainBuf[cipherLen] = '\0';
        dec_us = t1 - t0;

        bool ok = extractMsgId(plainBuf, msg_id);
        replay  = ok && (msg_id <= last_msg_id) ? 1 : 0;
        if (ok && !replay) last_msg_id = msg_id;

        uint32_t heap_after = ESP.getFreeHeap();
        uint32_t heap_min   = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);

        Serial.printf(
            "Recv: enc=1 algorithm=CTR bytes=%u dec_time_us=%lu"
            " msg_id=%lu replay=%d heap_before=%lu heap_after=%lu heap_min=%lu\n",
            length, (unsigned long)dec_us,
            (unsigned long)msg_id, replay,
            (unsigned long)heap_before,
            (unsigned long)heap_after,
            (unsigned long)heap_min);

        publishMetaRx(msg_id, 1, "CTR", length, dec_us,
                      replay, 0, heap_before, heap_after, heap_min);
        return;
    }

// Flag 2  –  AES-GCM
// Frame: [2][nonce 12][ciphertext][tag 16]
    if (flag == 2) {
        if (length < (unsigned)(1 + GCM_NONCE_LEN + 1 + GCM_TAG_LEN)) {
            Serial.printf("Recv: drop reason=short_gcm_frame bytes=%u\n", length);
            return;
        }
        const uint8_t *nonce = (const uint8_t*)(payload + 1);
        const uint8_t *ct    = (const uint8_t*)(payload + 1 + GCM_NONCE_LEN);
        int ct_and_tag = (int)length - (1 + GCM_NONCE_LEN);
        int ct_len     = ct_and_tag - GCM_TAG_LEN;
        if (ct_len <= 0) { Serial.println("Recv: drop reason=gcm_ct_len_invalid"); return; }
        if (ct_len >= (int)sizeof(plainBuf)) ct_len = (int)sizeof(plainBuf) - 1;
        const uint8_t *tag = ct + ct_len;

        unsigned long t0 = micros();
        bool ok_auth = gcm_decrypt_verify(
            AES_KEY_128, sizeof(AES_KEY_128),
            nonce, GCM_NONCE_LEN,
            ct, ct_len, tag, GCM_TAG_LEN,
            (uint8_t*)plainBuf);
        unsigned long t1 = micros();

        dec_us = t1 - t0;
        uint32_t heap_after = ESP.getFreeHeap();
        uint32_t heap_min   = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);

        if (!ok_auth) {
            auth_fail = 1;
            Serial.printf(
                "Recv: enc=2 algorithm=GCM bytes=%u dec_time_us=%lu auth_fail=1"
                " heap_before=%lu heap_after=%lu heap_min=%lu\n",
                length, (unsigned long)dec_us,
                (unsigned long)heap_before,
                (unsigned long)heap_after,
                (unsigned long)heap_min);
            publishMetaRx(0, 2, "GCM", length, dec_us,
                          0, 1, heap_before, heap_after, heap_min);
            return;
        }
        plainBuf[ct_len] = '\0';
        bool ok_id = extractMsgId(plainBuf, msg_id);
        replay = ok_id && (msg_id <= last_msg_id) ? 1 : 0;
        if (ok_id && !replay) last_msg_id = msg_id;

        Serial.printf(
            "Recv: enc=2 algorithm=GCM bytes=%u dec_time_us=%lu"
            " msg_id=%lu replay=%d auth_fail=0"
            " heap_before=%lu heap_after=%lu heap_min=%lu\n",
            length, (unsigned long)dec_us,
            (unsigned long)msg_id, replay,
            (unsigned long)heap_before,
            (unsigned long)heap_after,
            (unsigned long)heap_min);

        publishMetaRx(msg_id, 2, "GCM", length, dec_us,
                      replay, 0, heap_before, heap_after, heap_min);
        return;
    }

// Flag 3  –  ChaCha20-Poly1305
// Frame: [3][nonce 12][ciphertext][tag 16]

    if (flag == 3) {
        if (length < (unsigned)(1 + CHA_NONCE_LEN + 1 + CHA_TAG_LEN)) {
            Serial.printf("Recv: drop reason=short_cha_frame bytes=%u\n", length);
            return;
        }
        const uint8_t *nonce = (const uint8_t*)(payload + 1);
        const uint8_t *ct    = (const uint8_t*)(payload + 1 + CHA_NONCE_LEN);
        int ct_and_tag = (int)length - (1 + CHA_NONCE_LEN);
        int ct_len     = ct_and_tag - CHA_TAG_LEN;
        if (ct_len <= 0) { Serial.println("Recv: drop reason=cha_ct_len_invalid"); return; }
        if (ct_len >= (int)sizeof(plainBuf)) ct_len = (int)sizeof(plainBuf) - 1;
        const uint8_t *tag = ct + ct_len;

        unsigned long t0 = micros();
        bool ok_auth = chacha_decrypt_verify(
            nonce, ct, ct_len, tag, (uint8_t*)plainBuf);
        unsigned long t1 = micros();

        dec_us = t1 - t0;
        uint32_t heap_after = ESP.getFreeHeap();
        uint32_t heap_min   = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);

        if (!ok_auth) {
            auth_fail = 1;
            Serial.printf(
                "Recv: enc=3 algorithm=CHACHA20 bytes=%u dec_time_us=%lu auth_fail=1"
                " heap_before=%lu heap_after=%lu heap_min=%lu\n",
                length, (unsigned long)dec_us,
                (unsigned long)heap_before,
                (unsigned long)heap_after,
                (unsigned long)heap_min);
            publishMetaRx(0, 3, "CHACHA20", length, dec_us,
                          0, 1, heap_before, heap_after, heap_min);
            return;
        }
        plainBuf[ct_len] = '\0';
        bool ok_id = extractMsgId(plainBuf, msg_id);
        replay = ok_id && (msg_id <= last_msg_id) ? 1 : 0;
        if (ok_id && !replay) last_msg_id = msg_id;

        Serial.printf(
            "Recv: enc=3 algorithm=CHACHA20 bytes=%u dec_time_us=%lu"
            " msg_id=%lu replay=%d auth_fail=0"
            " heap_before=%lu heap_after=%lu heap_min=%lu\n",
            length, (unsigned long)dec_us,
            (unsigned long)msg_id, replay,
            (unsigned long)heap_before,
            (unsigned long)heap_after,
            (unsigned long)heap_min);

        publishMetaRx(msg_id, 3, "CHACHA20", length, dec_us,
                      replay, 0, heap_before, heap_after, heap_min);
        return;
    }

// Flag 4  –  ASCON-AEAD128
// Frame: [4][nonce 16][ciphertext][tag 16]
    if (flag == 4) {
        if (length < (unsigned)(1 + ASCON_NONCE_LEN + 1 + ASCON_TAG_LEN)) {
            Serial.printf("Recv: drop reason=short_ascon_frame bytes=%u\n", length);
            return;
        }
        const uint8_t *nonce = (const uint8_t*)(payload + 1);
        const uint8_t *ct    = (const uint8_t*)(payload + 1 + ASCON_NONCE_LEN);
        int ct_and_tag = (int)length - (1 + ASCON_NONCE_LEN);
        int ct_len     = ct_and_tag - ASCON_TAG_LEN;
        if (ct_len <= 0) { Serial.println("Recv: drop reason=ascon_ct_len_invalid"); return; }
        if (ct_len >= (int)sizeof(plainBuf)) ct_len = (int)sizeof(plainBuf) - 1;
        const uint8_t *tag = ct + ct_len;

        unsigned long t0 = micros();
        bool ok_auth = ascon128a_decrypt(
            ASCON_KEY_128, nonce,
            ct, (size_t)ct_len, tag,
            (uint8_t*)plainBuf);
        unsigned long t1 = micros();

        dec_us = t1 - t0;
        uint32_t heap_after = ESP.getFreeHeap();
        uint32_t heap_min   = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);

        if (!ok_auth) {
            auth_fail = 1;
            Serial.printf(
                "Recv: enc=4 algorithm=ASCON128 bytes=%u dec_time_us=%lu auth_fail=1"
                " heap_before=%lu heap_after=%lu heap_min=%lu\n",
                length, (unsigned long)dec_us,
                (unsigned long)heap_before,
                (unsigned long)heap_after,
                (unsigned long)heap_min);
            publishMetaRx(0, 4, "ASCON128", length, dec_us,
                          0, 1, heap_before, heap_after, heap_min);
            return;
        }
        plainBuf[ct_len] = '\0';
        bool ok_id = extractMsgId(plainBuf, msg_id);
        replay = ok_id && (msg_id <= last_msg_id) ? 1 : 0;
        if (ok_id && !replay) last_msg_id = msg_id;

        Serial.printf(
            "Recv: enc=4 algorithm=ASCON128 bytes=%u dec_time_us=%lu"
            " msg_id=%lu replay=%d auth_fail=0"
            " heap_before=%lu heap_after=%lu heap_min=%lu\n",
            length, (unsigned long)dec_us,
            (unsigned long)msg_id, replay,
            (unsigned long)heap_before,
            (unsigned long)heap_after,
            (unsigned long)heap_min);

        publishMetaRx(msg_id, 4, "ASCON128", length, dec_us,
                      replay, 0, heap_before, heap_after, heap_min);
        return;
    }

    Serial.printf("Recv: drop reason=unknown_flag flag=%u bytes=%u\n",
                  flag, length);
}

//MQTT connect helper
static void connectMqtt() {
    while (!mqtt.connected()) {
        Serial.println("Connecting to MQTT...");
        if (mqtt.connect("esp32-receiver")) {
            Serial.println("MQTT connected");
            mqtt.subscribe(TOPIC_DATA);
            Serial.println("Subscribed to TOPIC_DATA");
        } else {
            Serial.printf("MQTT failed, rc=%d\n", mqtt.state());
            delay(2000);
        }
    }
}

//setup
void setup() {
    Serial.begin(115200);
    delay(100);

    WiFi.begin(WIFI_SSID, WIFI_PASS);
    Serial.print("Connecting to WiFi");
    while (WiFi.status() != WL_CONNECTED) { delay(500); Serial.print("."); }
    Serial.println("\nWiFi connected");

    wifi_client.setCACert(AWS_ROOT_CA);
    wifi_client.setCertificate(AWS_DEVICE_CERT);
    wifi_client.setPrivateKey(AWS_PRIVATE_KEY);

    WiFi.setSleep(false);
    mqtt.setServer(AWS_IOT_ENDPOINT, AWS_IOT_PORT);
    mqtt.setBufferSize(2500);
    mqtt.setKeepAlive(60);
    mqtt.setCallback(onMessage);

    connectMqtt();
}

// main loop
void loop() {
    if (!mqtt.connected()) connectMqtt();
    mqtt.loop();
}
