#ifndef UNICODE
#define UNICODE
#endif

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <wlanapi.h>
#include <objbase.h>
#include <wtypes.h>

#include <stdio.h>
#include <stdlib.h>

// C++ helpers used by the (simulated) password-cracker integration
#include <string>
#include <cstddef>
#include <iostream>

// Need to link with Wlanapi.lib, Ole32.lib, Iphlpapi.lib, and Ws2_32.lib
#pragma comment(lib, "wlanapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

// Helper to get string for Auth Algorithm
const wchar_t* GetAuthAlgoString(DOT11_AUTH_ALGORITHM algo) {
    switch (algo) {
    case DOT11_AUTH_ALGO_80211_OPEN: return L"Open";
    case DOT11_AUTH_ALGO_80211_SHARED_KEY: return L"Shared Key (WEP)";
    case DOT11_AUTH_ALGO_WPA: return L"WPA-Enterprise";
    case DOT11_AUTH_ALGO_WPA_PSK: return L"WPA-Personal";
    case DOT11_AUTH_ALGO_WPA_NONE: return L"WPA-None";
    case DOT11_AUTH_ALGO_RSNA: return L"WPA2-Enterprise";
    case DOT11_AUTH_ALGO_RSNA_PSK: return L"WPA2-Personal";
    case DOT11_AUTH_ALGO_WPA3: return L"WPA3-Enterprise";
    case DOT11_AUTH_ALGO_WPA3_SAE: return L"WPA3-Personal (SAE)";
    default: return L"Unknown";
    }
}

// Helper to get string for Cipher Algorithm
const wchar_t* GetCipherAlgoString(DOT11_CIPHER_ALGORITHM algo) {
    switch (algo) {
    case DOT11_CIPHER_ALGO_NONE: return L"None";
    case DOT11_CIPHER_ALGO_WEP40: return L"WEP-40";
    case DOT11_CIPHER_ALGO_TKIP: return L"TKIP";
    case DOT11_CIPHER_ALGO_CCMP: return L"CCMP (AES)";
    case DOT11_CIPHER_ALGO_WEP104: return L"WEP-104";
    case DOT11_CIPHER_ALGO_GCMP: return L"GCMP";
    case DOT11_CIPHER_ALGO_WEP: return L"WEP";
    default: return L"Unknown";
    }
}

// Forward declaration for the integrated demo cracker

// Forward declaration for the integrated demo cracker
std::string crackPassword(const std::string& wifiName);
// Forward declaration for PrintBssList
void PrintBssList(HANDLE hClient, const GUID* pIfGuid, DOT11_SSID* pDot11Ssid, BOOL bSecurityEnabled);

// Helper to print IP address of the interface if connected
void PrintInterfaceIP(const GUID& interfaceGuid) {
    PIP_ADAPTER_ADDRESSES pAddresses = NULL;
    ULONG outBufLen = 15000;
    DWORD dwRetVal = 0;

    // Allocate memory for IP_ADAPTER_ADDRESSES
    pAddresses = (PIP_ADAPTER_ADDRESSES)malloc(outBufLen);
    if (pAddresses == NULL) return;

    // Retry with larger buffer if needed
    if ((dwRetVal = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, NULL, pAddresses, &outBufLen)) == ERROR_BUFFER_OVERFLOW) {
        free(pAddresses);
        pAddresses = (PIP_ADAPTER_ADDRESSES)malloc(outBufLen);
        if (pAddresses == NULL) return;
        dwRetVal = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, NULL, pAddresses, &outBufLen);
    }

    if (dwRetVal == NO_ERROR) {
        PIP_ADAPTER_ADDRESSES pCurrAddresses = pAddresses;
        while (pCurrAddresses) {
            // Check if this adapter matches the WLAN interface GUID
            // The AdapterName in pCurrAddresses is a string {GUID}.
            // We need to compare it with our interfaceGuid.
            
            // Convert GUID to string to compare
            WCHAR guidString[39];
            if (StringFromGUID2(interfaceGuid, (LPOLESTR)&guidString, 39)) {
                // pCurrAddresses->AdapterName is LPSTR (char*), guidString is WCHAR.
                // We need to convert or compare carefully. 
                // However, AdapterName usually has the format "{...}".
                
                // Let's just do a quick conversion of AdapterName to wstring for comparison
                std::string aname = pCurrAddresses->AdapterName;
                std::wstring wname(aname.begin(), aname.end());
                
                // guidString is like "{xxxxxxxx-xxxx...}"
                // wname is like "{xxxxxxxx-xxxx...}"
                
                if (_wcsicmp(wname.c_str(), guidString) == 0) {
                    // Match found! Print IPs.
                    PIP_ADAPTER_UNICAST_ADDRESS pUnicast = pCurrAddresses->FirstUnicastAddress;
                    while (pUnicast != NULL) {
                        void* addrPtr = NULL;
                        char ipStr[INET6_ADDRSTRLEN] = { 0 };
                        
        // Convert to wide char for logging if needed or just use standard wprintf
        if (pUnicast->Address.lpSockaddr->sa_family == AF_INET) {
            addrPtr = &((struct sockaddr_in*)pUnicast->Address.lpSockaddr)->sin_addr;
            if (inet_ntop(AF_INET, addrPtr, ipStr, sizeof(ipStr))) {
                 wprintf(L"    IP Address (IPv4): %hs\n", ipStr);
            }
        } else if (pUnicast->Address.lpSockaddr->sa_family == AF_INET6) {
            addrPtr = &((struct sockaddr_in6*)pUnicast->Address.lpSockaddr)->sin6_addr;
            if (inet_ntop(AF_INET6, addrPtr, ipStr, sizeof(ipStr))) {
                 wprintf(L"    IP Address (IPv6): %hs\n", ipStr);
            }
        }
                        
                        pUnicast = pUnicast->Next;
                    }
                }
            }
            pCurrAddresses = pCurrAddresses->Next;
        }
    }
    
    if (pAddresses) {
        free(pAddresses);
    }
}


int wmain(int argc, wchar_t** argv)
{
    bool demoCrack = false;
    for (int ai = 1; ai < argc; ++ai) {
        if (_wcsicmp(argv[ai], L"--demo-crack") == 0 || _wcsicmp(argv[ai], L"-c") == 0) {
            demoCrack = true;
        }
    }
    HANDLE hClient = NULL;
    DWORD dwMaxClient = 2;      // WinXP with SP3 and Wireless LAN API for SP3 installed
    DWORD dwCurVersion = 0;
    DWORD dwResult = 0;
    int iRet = 0;

    WCHAR GuidString[39] = {0};

    unsigned int i, j;

    /* variables used for WlanEnumInterfaces */
    PWLAN_INTERFACE_INFO_LIST pIfList = NULL;
    PWLAN_INTERFACE_INFO pIfInfo = NULL;

    /* variables used for WlanScan */
    // varying not used in this simple example

    /* variables used for WlanGetAvailableNetworkList */
    PWLAN_AVAILABLE_NETWORK_LIST pNetworkList = NULL;
    PWLAN_AVAILABLE_NETWORK pNetworkEntry = NULL;

    wprintf(L"Initializing WlanAPI...\n");

    // 1. Open Handle
    dwResult = WlanOpenHandle(dwMaxClient, NULL, &dwCurVersion, &hClient);
    if (dwResult != ERROR_SUCCESS) {
        wprintf(L"WlanOpenHandle failed with error: %u\n", dwResult);
        return 1;
    }

    // 2. Enumerate Interfaces
    dwResult = WlanEnumInterfaces(hClient, NULL, &pIfList);
    if (dwResult != ERROR_SUCCESS) {
        wprintf(L"WlanEnumInterfaces failed with error: %u\n", dwResult);
        // Clean up
        WlanCloseHandle(hClient, NULL);
        return 1;
    }

    wprintf(L"Num Interfaces: %lu\n", pIfList->dwNumberOfItems);

    for (i = 0; i < (int) pIfList->dwNumberOfItems; i++) {
        pIfInfo = (WLAN_INTERFACE_INFO *) &pIfList->InterfaceInfo[i];
        
        // Print Interface GUID
        if (StringFromGUID2(pIfInfo->InterfaceGuid, (LPOLESTR) &GuidString, 39)) { 
            wprintf(L"  Interface Index[%d]: %ls\n", i, GuidString);
        }

        // 3. Trigger Scan
        wprintf(L"  Scanning...\n");
        dwResult = WlanScan(hClient, &pIfInfo->InterfaceGuid, NULL, NULL, NULL);
        if (dwResult != ERROR_SUCCESS) {
            wprintf(L"  WlanScan failed with error: %u\n", dwResult);
            // Continue to next interface or try to get list anyway
        }

        // Wait a bit for scan to populate (Real apps should use notifications)
        wprintf(L"  Waiting 4 seconds for scan results...\n");
        Sleep(4000); 

        // 4. Get Available Network List
        dwResult = WlanGetAvailableNetworkList(hClient,
                                             &pIfInfo->InterfaceGuid,
                                             0, 
                                             NULL, 
                                             &pNetworkList);

        if (dwResult != ERROR_SUCCESS) {
            wprintf(L"  WlanGetAvailableNetworkList failed with error: %u\n", dwResult);
            continue;
        }

        wprintf(L"  Found %lu networks.\n", pNetworkList->dwNumberOfItems);

        for (j = 0; j < pNetworkList->dwNumberOfItems; j++) {
            pNetworkEntry = (WLAN_AVAILABLE_NETWORK *) &pNetworkList->Network[j];

            wprintf(L"    SSID: ");
            if (pNetworkEntry->dot11Ssid.uSSIDLength == 0) {
                wprintf(L"(Hidden Network)\n");
            } else {
                // SSID is raw bytes, usually ASCII/UTF-8. Print as chars.
                for (unsigned long k = 0; k < pNetworkEntry->dot11Ssid.uSSIDLength; k++) {
                    wprintf(L"%c", (int)pNetworkEntry->dot11Ssid.ucSSID[k]);
                }
                wprintf(L"\n");
            }

            // If demo cracking enabled, attempt simulated crack for this SSID
            if (demoCrack && pNetworkEntry->dot11Ssid.uSSIDLength > 0) {
                std::string ssidStr;
                ssidStr.reserve(pNetworkEntry->dot11Ssid.uSSIDLength);
                for (unsigned long k = 0; k < pNetworkEntry->dot11Ssid.uSSIDLength; k++) {
                    ssidStr.push_back(static_cast<char>(pNetworkEntry->dot11Ssid.ucSSID[k]));
                }
                std::string found = crackPassword(ssidStr);
                if (found != "unknown") {
                    std::cout << "    [DEMO CRACK] SSID '" << ssidStr << "' -> password: " << found << std::endl;
                } else {
                    std::cout << "    [DEMO CRACK] SSID '" << ssidStr << "' -> not found within demo limits" << std::endl;
                }
            }

            // Available Network List doesn't natively provide BSSID (MAC) of the Access Point
            // because multiple APs might serve the same SSID. It provides a "Profile" view.
            
            wprintf(L"    Signal Quality: %lu\n", pNetworkEntry->wlanSignalQuality);

            // Security Analysis
            const wchar_t* authStr = GetAuthAlgoString(pNetworkEntry->dot11DefaultAuthAlgorithm);
            const wchar_t* cipherStr = GetCipherAlgoString(pNetworkEntry->dot11DefaultCipherAlgorithm);

            wprintf(L"    Auth: %ls\n", authStr);
            wprintf(L"    Cipher: %ls\n", cipherStr);

            // Check for weak security
            bool isWeak = false;
            // Open Network
            if (pNetworkEntry->dot11DefaultAuthAlgorithm == DOT11_AUTH_ALGO_80211_OPEN) isWeak = true;
            // WEP
            if (pNetworkEntry->dot11DefaultAuthAlgorithm == DOT11_AUTH_ALGO_80211_SHARED_KEY ||
                pNetworkEntry->dot11DefaultCipherAlgorithm == DOT11_CIPHER_ALGO_WEP40 ||
                pNetworkEntry->dot11DefaultCipherAlgorithm == DOT11_CIPHER_ALGO_WEP104) isWeak = true;
            // TKIP (Deprecated)
            if (pNetworkEntry->dot11DefaultCipherAlgorithm == DOT11_CIPHER_ALGO_TKIP) isWeak = true;

            if (isWeak) {
                 wprintf(L"    [WARNING: WEAK SECURITY DETECTED]\n");
            }

            // Print MAC Addresses (BSSIDs)
            PrintBssList(hClient, &pIfInfo->InterfaceGuid, &pNetworkEntry->dot11Ssid, pNetworkEntry->bSecurityEnabled);

            // Check if connected to this network and print IP
            if (pNetworkEntry->dwFlags & WLAN_AVAILABLE_NETWORK_CONNECTED) {
                wprintf(L"    [Connected] Fetching IP Address...\n");
                PrintInterfaceIP(pIfInfo->InterfaceGuid);
            } else {
                wprintf(L"    [Not Connected] IP Address unavailable\n");
            }

            wprintf(L"\n");
        }

        if (pNetworkList != NULL) {
            WlanFreeMemory(pNetworkList);
            pNetworkList = NULL;
        }
    }

    if (pIfList != NULL) {
        WlanFreeMemory(pIfList);
        pIfList = NULL;
    }

    if (hClient != NULL) {
        WlanCloseHandle(hClient, NULL);
        hClient = NULL;
    }

    return 0;
}

// Print BSS list (BSSID/MAC, RSSI, channel) for a given SSID (or all if pDot11Ssid==NULL)
void PrintBssList(HANDLE hClient, const GUID* pIfGuid, DOT11_SSID* pDot11Ssid, BOOL bSecurityEnabled)
{
    PWLAN_BSS_LIST pBssList = NULL;
    // Call with NULL SSID to get all BSSIDs on this interface, which is often more reliable.
    DWORD dwResult = WlanGetNetworkBssList(hClient,
                                           pIfGuid,
                                           NULL, 
                                           dot11_BSS_type_any,
                                           FALSE, // bSecurityEnabled is ignored if pDot11Ssid is NULL
                                           NULL,
                                           &pBssList);

    if (dwResult != ERROR_SUCCESS) {
        wprintf(L"      WlanGetNetworkBssList failed with error: %u\n", dwResult);
        return;
    }

    if (pBssList == NULL || pBssList->dwNumberOfItems == 0) {
        wprintf(L"      (No BSSID entries found for this interface)\n");
        if (pBssList) WlanFreeMemory(pBssList);
        return;
    }

    bool foundAny = false;
    for (DWORD i = 0; i < pBssList->dwNumberOfItems; i++) {
        const WLAN_BSS_ENTRY &entry = pBssList->wlanBssEntries[i];

        // If a specific SSID was requested, filter for it
        if (pDot11Ssid != NULL) {
            if (entry.dot11Ssid.uSSIDLength != pDot11Ssid->uSSIDLength ||
                memcmp(entry.dot11Ssid.ucSSID, pDot11Ssid->ucSSID, pDot11Ssid->uSSIDLength) != 0) {
                continue;
            }
        }
        
        foundAny = true;

        // Print BSSID (MAC)
        wprintf(L"      BSSID: %02x:%02x:%02x:%02x:%02x:%02x\n",
                entry.dot11Bssid[0], entry.dot11Bssid[1], entry.dot11Bssid[2],
                entry.dot11Bssid[3], entry.dot11Bssid[4], entry.dot11Bssid[5]);

        // RSSI (in dBm)
        wprintf(L"      RSSI (dBm): %ld\n", entry.lRssi);

        // Signal Quality (0-100)
        wprintf(L"      Signal Quality: %u\n", entry.uLinkQuality);

        // Channel calculation: center frequency is in kHz
        ULONG freqKHz = entry.ulChCenterFrequency;
        if (freqKHz != 0) {
            double freqMHz = freqKHz / 1000.0;
            int channel = 0;
            if (freqMHz >= 2412 && freqMHz <= 2472) {
                channel = (int)((freqMHz - 2407) / 5.0 + 0.5);
            } else if ((int)freqMHz == 2484) {
                channel = 14;
            } else if (freqMHz >= 5000) {
                channel = (int)((freqMHz - 5000) / 5.0 + 0.5);
            }
            if (channel != 0) {
                wprintf(L"      Channel: %d (center %.0f MHz)\n", channel, freqMHz);
            } else {
                wprintf(L"      Center Frequency: %.0f MHz\n", freqMHz);
            }
        }
        wprintf(L"\n");
    }

    if (!foundAny && pDot11Ssid != NULL) {
         wprintf(L"      (No BSSID entries matched this specific SSID)\n");
    }

    WlanFreeMemory(pBssList);
}

// --- Begin integrated (simulated) password-cracker helpers ---
// NOTE: These functions are simulation-only and do NOT perform real network attacks.
// `tryPassword` returns true only for a hard-coded test case; do NOT use for unauthorized access.

bool tryPassword(const std::string& wifiName, const std::string& password) {
    // Simulated check (replace with real connection attempt only if you have explicit authorization)
    if (wifiName == "MyWifi" && password == "password123") {
        return true;
    }
    return false;
}

static bool incrementPassword(std::string &password, const std::string &charset) {
    int i = static_cast<int>(password.size()) - 1;
    while (i >= 0) {
        std::size_t pos = charset.find(password[i]);
        if (pos == std::string::npos) {
            password[i] = charset[0];
            --i;
            continue;
        }
        if (pos + 1 < charset.size()) {
            password[i] = charset[pos + 1];
            return true;
        }
        password[i] = charset[0];
        --i;
    }
    return false;
}

std::string crackPassword(const std::string& wifiName) {
    const std::string charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const int maxLength = 6; // keep short for demo

    for (int length = 1; length <= maxLength; ++length) {
        std::string password(length, charset[0]);
        while (true) {
            if (tryPassword(wifiName, password)) {
                return password;
            }
            if (!incrementPassword(password, charset)) break;
        }
    }

    return std::string("unknown");
}

// --- End integrated password-cracker helpers ---