/**
 * DEFENDER - Centralized Offline Multilingual Translations (Phase 2.6 Stage 4)
 *
 * Supported languages:
 * - en: English (default & fallback)
 * - hi: Hindi (हिन्दी)
 * - te: Telugu (తెలుగు)
 *
 * Security & correctness rules:
 * - 100% local static dictionary; zero external translation APIs.
 * - Never translates actual URLs, hostnames, or domain names.
 * - Never alters security scores or detection logic.
 */

export const SUPPORTED_LANGUAGES = Object.freeze(["en", "hi", "te"]);
export const DEFAULT_LANGUAGE = "en";
export const LANGUAGE_STORAGE_KEY = "defender_language";

export const TRANSLATIONS = {
  en: {
    "status.ready": "Local Analysis Ready",
    "nav.home": "Home",
    "nav.history": "History",
    "nav.settings": "Settings",

    "popup.heading": "Check a website",
    "popup.subtitle": "Paste a link to check for suspicious activity.",
    "popup.placeholder": "https://example.com",
    "popup.clearInputAria": "Clear URL input",
    "popup.checkBtn": "Check Website",
    "popup.indicatorsHeading": "Detected Warning Indicators",
    "popup.noFindings": "No obvious suspicious URL patterns were found by local checks.",
    "popup.recommendedActionHeading": "Recommended Action",
    "popup.destinationDomain": "Destination domain:",
    "popup.riskScore": "Risk Score:",
    "popup.riskContribution": "Risk contribution:",
    "popup.points": "points",
    "popup.evidenceLabel": "Evidence:",

    "severity.weak": "weak",
    "severity.moderate": "moderate",
    "severity.strong": "strong",

    "risk.LOW_CONCERN.label": "LOW CONCERN",
    "risk.LOW_CONCERN.summary": "No obvious warning signs were identified.",
    "risk.LOW_CONCERN.action":
      "You can proceed with normal caution. Always double-check the web address before signing in or sharing sensitive details.",

    "risk.MEDIUM_CONCERN.label": "MEDIUM CONCERN",
    "risk.MEDIUM_CONCERN.summary": "Some suspicious characteristics were found. Be careful.",
    "risk.MEDIUM_CONCERN.action":
      "Take a closer look at the website address and verify it through a trusted bookmark or official search result before entering personal information.",

    "risk.HIGH_CONCERN.label": "HIGH CONCERN",
    "risk.HIGH_CONCERN.summary":
      "Multiple significant warning signs were detected. Avoid entering sensitive information.",
    "risk.HIGH_CONCERN.action":
      "Do not enter passwords, payment details, or personal information on this page. Close it or verify the site independently through an official source.",

    "incident.heading": "What should I do now?",
    "incident.item1": "Do not enter passwords, OTPs, or payment information.",
    "incident.item2": "Close the suspicious page immediately.",
    "incident.item3":
      "If you already entered a password, change it using the official website directly.",
    "incident.item4":
      "If financial or card/UPI details were exposed, contact your bank immediately.",
    "incident.item5": "India Cybercrime Helpline: 1930",
    "incident.item6": "Official Reporting Portal: https://cybercrime.gov.in/",

    "disclaimer.title": "Keep in mind",
    "disclaimer.1": "Low concern does not guarantee that a website is safe.",
    "disclaimer.2": "HTTPS encryption does not guarantee that a website is legitimate.",
    "disclaimer.3": "Local rule-based analysis cannot detect every phishing attack.",
    "disclaimer.4": "A suspicious indicator is not automatically proof of malicious intent.",

    "error.INVALID_INPUT": "Please enter a website address.",
    "error.EMPTY_INPUT": "Please enter a website address to check.",
    "error.INPUT_TOO_LONG": "This web address is too long to safely inspect (maximum 4096 characters).",
    "error.MALFORMED_URL":
      "This does not look like a valid website address (for example: https://example.com).",
    "error.UNSUPPORTED_SCHEME":
      "This link type is not supported. Only HTTP and HTTPS web addresses can be checked.",
    "error.MISSING_HOSTNAME": "The web address is missing a website domain name.",

    "contextMenu.title": "Check this link with DEFENDER",

    "history.title": "Local Scan History",
    "history.subtitle":
      "Shows up to your 20 most recent user-initiated website checks, stored only on this device.",
    "history.clearBtn": "Clear History",
    "history.confirmPrompt": "Delete all saved scans?",
    "history.confirmBtn": "Confirm",
    "history.cancelBtn": "Cancel",
    "history.emptyTitle": "No scans recorded yet",
    "history.emptyText":
      "When you check a website link using the DEFENDER popup, your recent checks will appear here.",
    "history.clearedMsg": "Local scan history has been cleared.",
    "history.loadError": "Unable to load local scan history.",
    "history.clearError": "Failed to clear scan history.",

    "settings.title": "Settings & Information",
    "settings.subtitle": "Learn how DEFENDER works and manage your local scan data.",
    "settings.languageTitle": "Language",
    "settings.languageDesc": "Choose your preferred display language for warnings and menus.",
    "settings.languageLabel": "Display Language",
    "settings.languageSaved": "Language preference updated.",
    "settings.aboutTitle": "About DEFENDER",
    "settings.aboutText":
      "DEFENDER is a privacy-first browser security extension designed to help everyday internet users spot suspicious website links before trusting them. It turns technical URL warning signs into clear, plain-language guidance.",
    "settings.howTitle": "How Protection Works",
    "settings.howText1":
      "When you paste a link and click Check Website, DEFENDER inspects the web address locally inside your browser using rule-based checks such as IP-address hostnames, Punycode look-alike domains, misleading subdomains, unusual ports, encoding tricks, and suspicious keyword combinations.",
    "settings.howText2":
      "Important limits: Local rule-based analysis cannot detect every phishing site, and a low-concern result or HTTPS padlock does not guarantee that a website is safe or legitimate.",
    "settings.privacyTitle": "Privacy",
    "settings.privacy1": "All link checks run 100% locally in your browser.",
    "settings.privacy2":
      "DEFENDER never sends the URLs you check to external servers or third-party APIs.",
    "settings.privacy3":
      "DEFENDER does not track your browsing history, passwords, cookies, or form inputs.",
    "settings.privacy4":
      "Only links you explicitly check are saved to your device's local extension storage (up to 20 items).",
    "settings.dataTitle": "Data Management",
    "settings.dataText": "Remove all locally saved website checks from this browser.",
    "settings.clearHistoryBtn": "Clear Scan History",
    "settings.confirmPrompt": "Clear all saved scans?",
    "settings.clearedMsg": "All local scan history has been cleared.",
    "settings.versionTitle": "Version Information",
    "settings.versionLabel": "Phase 2.6",

    "rule.OBFUSCATED_IP_ADDRESS.title": "Obfuscated IP address format",
    "rule.OBFUSCATED_IP_ADDRESS.desc":
      "This link disguises an IP address using an unusual numeric, hex, or octal format instead of a normal domain name.",
    "rule.IP_HOSTNAME_LOCAL.title": "Local IP address used",
    "rule.IP_HOSTNAME_LOCAL.desc":
      "This link points to a local or private network IP address rather than a public domain name.",
    "rule.IP_HOSTNAME_PUBLIC.title": "IP address used instead of domain name",
    "rule.IP_HOSTNAME_PUBLIC.desc":
      "Legitimate websites almost always use a domain name rather than a raw IP address.",
    "rule.MIXED_SCRIPT_HOMOGRAPH.title": "Look-alike mixed-alphabet domain",
    "rule.MIXED_SCRIPT_HOMOGRAPH.desc":
      "This web address mixes letters from different alphabets to imitate a trusted website.",
    "rule.CONFUSABLE_BRAND_HOMOGRAPH.title": "Look-alike domain imitating a known brand",
    "rule.CONFUSABLE_BRAND_HOMOGRAPH.desc":
      "This domain uses look-alike characters that resemble a well-known brand.",
    "rule.PUNYCODE_DOMAIN.title": "Internationalized (Punycode) domain",
    "rule.PUNYCODE_DOMAIN.desc":
      "This web address uses non-English characters encoded as Punycode (xn--). Double-check the spelling.",
    "rule.MISLEADING_SUBDOMAIN.title": "Misleading domain structure",
    "rule.MISLEADING_SUBDOMAIN.desc":
      "The address places a familiar brand or domain term before the real website domain.",
    "rule.TYPOSQUATTING_BRAND.title": "Possible look-alike brand spelling",
    "rule.TYPOSQUATTING_BRAND.desc":
      "This domain spelling closely imitates a known brand, which is common in phishing links.",
    "rule.BRAND_IN_PATH_MISMATCH.title": "Brand name in path on unrelated domain",
    "rule.BRAND_IN_PATH_MISMATCH.desc":
      "The link path mentions a known brand, but the website domain is unrelated.",
    "rule.EXCESSIVE_HYPHENS.title": "Unusually hyphenated domain name",
    "rule.EXCESSIVE_HYPHENS.desc":
      "The main domain contains many hyphens, which is common in disposable phishing domains.",
    "rule.EXCESSIVE_SUBDOMAINS.title": "Excessive number of subdomains",
    "rule.EXCESSIVE_SUBDOMAINS.desc":
      "This web address has many nested subdomains that can push the real domain out of view.",
    "rule.LONG_HOSTNAME.title": "Unusually long domain name",
    "rule.LONG_HOSTNAME.desc": "The domain name itself is unusually long.",
    "rule.HIGH_ENTROPY_DOMAIN.title": "Random-looking domain name",
    "rule.HIGH_ENTROPY_DOMAIN.desc":
      "The domain name looks like a random mix of letters and numbers.",
    "rule.VERY_LONG_URL.title": "Unusually long web address",
    "rule.VERY_LONG_URL.desc":
      "Very long links are sometimes used to hide redirects or obscure the true destination.",
    "rule.LONG_URL.title": "Long web address",
    "rule.LONG_URL.desc": "This link is quite long; verify the main domain name carefully.",
    "rule.AT_SYMBOL_IN_AUTHORITY.title": 'Suspicious "@" symbol in web address',
    "rule.AT_SYMBOL_IN_AUTHORITY.desc":
      'Browsers ignore text before "@" in a web address and open the domain after it.',
    "rule.DOUBLE_ENCODED_URL.title": "Double-encoded characters in URL",
    "rule.DOUBLE_ENCODED_URL.desc":
      "Parts of this link are encoded multiple times, which can disguise the destination.",
    "rule.HEAVY_URL_ENCODING.title": "Heavy URL encoding",
    "rule.HEAVY_URL_ENCODING.desc":
      "This link contains many percent-encoded characters that make it harder to read.",
    "rule.PATH_DOUBLE_SLASH.title": "Unusual double slashes in path",
    "rule.PATH_DOUBLE_SLASH.desc":
      "The web address contains extra slashes (//) in its path, sometimes used in redirect tricks.",
    "rule.SUSPICIOUS_REDIRECT_TARGET.title": "Suspicious hidden redirect destination",
    "rule.SUSPICIOUS_REDIRECT_TARGET.desc":
      "This link includes a redirect parameter pointing to a suspicious external target.",
    "rule.EXTERNAL_REDIRECT_PARAM.title": "External redirect parameter",
    "rule.EXTERNAL_REDIRECT_PARAM.desc":
      "This link includes a redirect parameter pointing to another website.",
    "rule.MULTIPLE_SENSITIVE_KEYWORDS.title": "Multiple account or urgency keywords",
    "rule.MULTIPLE_SENSITIVE_KEYWORDS.desc":
      "The link combines several account or urgency terms commonly seen in phishing links.",
    "rule.PAIR_SENSITIVE_KEYWORDS.title": "Combination of account-related keywords",
    "rule.PAIR_SENSITIVE_KEYWORDS.desc":
      "The link includes multiple account-related words; verify the domain before signing in.",
    "rule.UNENCRYPTED_HTTP.title": "Unencrypted HTTP connection",
    "rule.UNENCRYPTED_HTTP.desc":
      "This link uses HTTP instead of HTTPS, so information sent is not encrypted.",
    "rule.DEV_PORT_NUMBER.title": "Non-standard port",
    "rule.DEV_PORT_NUMBER.desc":
      "This link uses a non-standard port, common for developer tools but rare for public sites.",
    "rule.UNUSUAL_PORT_NUMBER.title": "Unusual port number",
    "rule.UNUSUAL_PORT_NUMBER.desc":
      "This link specifies an unusual port instead of standard web ports (80 or 443).",
    "rule.HIGHER_RISK_TLD.title": "Commonly abused domain ending",
    "rule.HIGHER_RISK_TLD.desc":
      "This domain ending is frequently used in spam or phishing campaigns.",
    "rule.URL_SHORTENER.title": "Shortened web link",
    "rule.URL_SHORTENER.desc":
      "This link uses a URL shortener that hides the final destination until you visit it.",

    "download.unexpectedTitle": "DEFENDER: Unexpected Download Detected",
    "download.startedTitle": "DEFENDER — Download started",
    "download.completedTitle": "DEFENDER: Download Completed",
    "download.failedTitle": "DEFENDER: Download Scan Incomplete",
    "download.statusPending": "Scan pending",
    "download.statusUnknown": "Not scanned (agent unavailable)",
    "download.statusSkipped": "Skipped by category policy",
    "download.skippedBody":
      "Download completed — notification only. Security scanning was skipped by policy.",
    "download.completedRiskPrefix": "Download inspection completed. Risk:",
    "download.suspiciousStartupBody":
      "Potentially suspicious startup-related commands detected. Review this file before running it.",
    "download.cancelledBody": "Download was cancelled.",
    "download.interruptedBody": "Download was interrupted before completion.",
    "download.unknownSize": "Unknown size",

    "settings.scanPrefsTitle": "Download Scan Preferences",
    "settings.scanPrefsDesc":
      "Choose which downloaded file categories DEFENDER should scan locally. Suspicious disguises and double extensions are always checked.",
    "settings.scanPrefsSaved": "Download scan preferences saved.",
    "settings.pref.documents": "Documents (PDF, Office, RTF)",
    "settings.pref.executables": "Executables (EXE, DLL, MSI, SYS, SCR)",
    "settings.pref.scripts": "Scripts (JS, VBS, BAT, CMD, PS1, PY, SH)",
    "settings.pref.archives": "Archives (ZIP, RAR, 7Z, TAR, GZ)",
    "settings.pref.androidPackages": "Android Packages (APK)",
    "settings.pref.images": "Images (JPG, PNG, GIF, BMP, WEBP, TIFF, SVG)",
    "settings.pref.audio": "Audio (MP3, WAV, AAC, FLAC, OGG, M4A, WMA)",
    "settings.pref.videos": "Videos (MP4, MKV, AVI, MOV, WEBM, WMV, MPEG)",
    "settings.pref.downloadNotifications": "Show single download notification",
    "settings.pref.suspiciousWarnings": "Show suspicious download warnings",
    "nav.quarantine": "Quarantine",
    "quarantine.title": "Quarantine & File Management",
    "quarantine.subtitle": "Suspicious files moved here are isolated locally and cannot be executed accidentally.",
    "quarantine.refreshBtn": "Refresh",
    "quarantine.candidatesTitle": "Flagged Downloads Eligible for Quarantine",
    "quarantine.candidatesEmpty": "No flagged downloads waiting for quarantine.",
    "quarantine.vaultTitle": "Quarantined Files",
    "quarantine.emptyTitle": "No quarantined files",
    "quarantine.emptyText": "Files you choose to quarantine will appear here with their SHA-256 hash, scan verdict, and restore/delete controls.",
    "quarantine.labelCategory": "Category",
    "quarantine.labelSize": "File size",
    "quarantine.labelSha": "SHA-256",
    "quarantine.labelDownloadDate": "Downloaded",
    "quarantine.labelQuarantineDate": "Quarantined",
    "quarantine.quarantineBtn": "Quarantine File",
    "quarantine.restoreBtn": "Restore",
    "quarantine.deleteBtn": "Permanently Delete",
    "quarantine.confirmQuarantine": "Move this file into secure local quarantine?",
    "quarantine.confirmRestore": "Restore this file to its original folder?",
    "quarantine.confirmRestoreUnresolved": "Warning: This file has unresolved security detections. Restore it to its original folder only if you trust it.",
    "quarantine.confirmDelete": "Warning: Permanent deletion cannot be undone. Delete this quarantined file?",
    "quarantine.quarantineSuccess": "File moved to secure quarantine and verified.",
    "quarantine.restoreSuccess": "File verified and restored.",
    "quarantine.deleteSuccess": "Quarantined file permanently deleted.",
    "quarantine.actionError": "Quarantine operation failed.",
    "quarantine.agentUnavailable": "Local DEFENDER agent is unavailable.",
    "settings.pref.clamavEnabled": "Use local ClamAV antivirus when installed",
    "settings.clamavStatusLabel": "Local ClamAV status:",
    "settings.clamavInstalled": "Installed",
    "settings.clamavNotInstalled": "Not installed (optional)",
    "settings.clamavAgentUnavailable": "Local agent unavailable"
  },

  hi: {
    "status.ready": "स्थानीय जांच तैयार",
    "nav.home": "होम",
    "nav.history": "इतिहास",
    "nav.settings": "सेटिंग्स",

    "popup.heading": "वेबसाइट जांचें",
    "popup.subtitle": "संदिग्ध गतिविधि जांचने के लिए लिंक यहाँ पेस्ट करें।",
    "popup.placeholder": "https://example.com",
    "popup.clearInputAria": "URL साफ़ करें",
    "popup.checkBtn": "वेबसाइट जांचें",
    "popup.indicatorsHeading": "पाए गए चेतावनी संकेत",
    "popup.noFindings": "स्थानीय जांच में कोई स्पष्ट संदिग्ध पैटर्न नहीं मिला।",
    "popup.recommendedActionHeading": "सुझाया गया कदम",
    "popup.destinationDomain": "मुख्य डोमेन:",
    "popup.riskScore": "जोखिम स्कोर:",
    "popup.riskContribution": "जोखिम योगदान:",
    "popup.points": "अंक",
    "popup.evidenceLabel": "प्रमाण:",

    "severity.weak": "कमज़ोर",
    "severity.moderate": "मध्यम",
    "severity.strong": "गंभीर",

    "risk.LOW_CONCERN.label": "कम चिंता (LOW CONCERN)",
    "risk.LOW_CONCERN.summary": "कोई स्पष्ट चेतावनी संकेत नहीं मिले।",
    "risk.LOW_CONCERN.action":
      "सामान्य सावधानी के साथ आगे बढ़ें। लॉगिन या संवेदनशील जानकारी देने से पहले वेब पता जरूर जांचें।",

    "risk.MEDIUM_CONCERN.label": "मध्यम चिंता (MEDIUM CONCERN)",
    "risk.MEDIUM_CONCERN.summary": "कुछ संदिग्ध लक्षण मिले हैं। सावधान रहें।",
    "risk.MEDIUM_CONCERN.action":
      "व्यक्तिगत जानकारी डालने से पहले वेबसाइट के पते को ध्यान से देखें और विश्वसनीय बुकमार्क या आधिकारिक सर्च से सत्यापित करें।",

    "risk.HIGH_CONCERN.label": "अधिक चिंता (HIGH CONCERN)",
    "risk.HIGH_CONCERN.summary":
      "कई गंभीर चेतावनी संकेत मिले हैं। संवेदनशील जानकारी न डालें।",
    "risk.HIGH_CONCERN.action":
      "इस पेज पर पासवर्ड, भुगतान विवरण या व्यक्तिगत जानकारी न डालें। इसे बंद करें और आधिकारिक स्रोत से साइट की पुष्टि करें।",

    "incident.heading": "अब मुझे क्या करना चाहिए?",
    "incident.item1": "पासवर्ड, OTP या भुगतान की जानकारी न डालें।",
    "incident.item2": "संदिग्ध पेज को तुरंत बंद करें।",
    "incident.item3": "यदि आपने पासवर्ड डाल दिया है, तो सीधे आधिकारिक वेबसाइट पर जाकर उसे बदलें।",
    "incident.item4": "यदि बैंक, कार्ड या UPI जानकारी साझा हुई है, तो तुरंत अपने बैंक से संपर्क करें।",
    "incident.item5": "भारत साइबर क्राइम हेल्पलाइन: 1930",
    "incident.item6": "आधिकारिक रिपोर्टिंग पोर्टल: https://cybercrime.gov.in/",

    "disclaimer.title": "ध्यान रखें",
    "disclaimer.1": "कम चिंता का मतलब यह नहीं है कि वेबसाइट पूरी तरह सुरक्षित है।",
    "disclaimer.2": "HTTPS एन्क्रिप्शन का होना वेबसाइट के असली होने की गारंटी नहीं है।",
    "disclaimer.3": "स्थानीय नियम-आधारित जांच हर फ़िशिंग हमले को नहीं पकड़ सकती।",
    "disclaimer.4": "संदिग्ध संकेत अपने आप में दुर्भावनापूर्ण इरादे का प्रमाण नहीं है।",

    "error.INVALID_INPUT": "कृपया एक वेबसाइट पता दर्ज करें।",
    "error.EMPTY_INPUT": "जांचने के लिए कृपया एक वेबसाइट पता दर्ज करें।",
    "error.INPUT_TOO_LONG": "यह वेब पता जांचने के लिए बहुत लंबा है (अधिकतम 4096 अक्षर)।",
    "error.MALFORMED_URL": "यह एक वैध वेबसाइट पता नहीं लगता (उदाहरण: https://example.com)।",
    "error.UNSUPPORTED_SCHEME":
      "यह लिंक प्रकार समर्थित नहीं है। केवल HTTP और HTTPS वेब पते जांचे जा सकते हैं।",
    "error.MISSING_HOSTNAME": "वेब पते में वेबसाइट का डोमेन नाम नहीं है।",

    "contextMenu.title": "DEFENDER से यह लिंक जांचें",

    "history.title": "स्थानीय स्कैन इतिहास",
    "history.subtitle":
      "आपके द्वारा जांची गई नवीनतम 20 वेबसाइटों की सूची, जो केवल इस डिवाइस पर सुरक्षित रहती है।",
    "history.clearBtn": "इतिहास साफ़ करें",
    "history.confirmPrompt": "सभी सहेजे गए स्कैन हटाएं?",
    "history.confirmBtn": "पुष्टि करें",
    "history.cancelBtn": "रद्द करें",
    "history.emptyTitle": "अभी कोई स्कैन सहेजा नहीं गया है",
    "history.emptyText":
      "जब आप DEFENDER पॉपअप से कोई लिंक जांचेंगे, तो आपकी हाल की जांच यहाँ दिखाई देंगी।",
    "history.clearedMsg": "स्थानीय स्कैन इतिहास साफ़ कर दिया गया है।",
    "history.loadError": "स्थानीय स्कैन इतिहास लोड नहीं हो सका।",
    "history.clearError": "स्कैन इतिहास साफ़ करने में विफल।",

    "settings.title": "सेटिंग्स और जानकारी",
    "settings.subtitle": "जानें कि DEFENDER कैसे काम करता है और अपना स्थानीय डेटा प्रबंधित करें।",
    "settings.languageTitle": "भाषा (Language)",
    "settings.languageDesc": "चेतावनियों और मेनू के लिए अपनी पसंदीदा भाषा चुनें।",
    "settings.languageLabel": "प्रदर्शन भाषा",
    "settings.languageSaved": "भाषा प्राथमिकता सहेजी गई।",
    "settings.aboutTitle": "DEFENDER के बारे में",
    "settings.aboutText":
      "DEFENDER एक गोपनीयता-प्रथम ब्राउज़र सुरक्षा एक्सटेंशन है जो आम उपयोगकर्ताओं को संदिग्ध वेबसाइट लिंक पहचानने में मदद करता है।",
    "settings.howTitle": "सुरक्षा कैसे काम करती है",
    "settings.howText1":
      "जब आप लिंक पेस्ट करके वेबसाइट जांचें पर क्लिक करते हैं, तो DEFENDER आपके ब्राउज़र में ही IP पते, Punycode नकली डोमेन, भ्रामक सबडोमेन, असामान्य पोर्ट और संदिग्ध शब्दों की जांच करता है।",
    "settings.howText2":
      "महत्वपूर्ण सीमाएं: स्थानीय नियम-आधारित विश्लेषण हर फ़िशिंग साइट को नहीं पकड़ सकता, और कम चिंता या HTTPS का मतलब वेबसाइट का सुरक्षित होना नहीं है।",
    "settings.privacyTitle": "गोपनीयता",
    "settings.privacy1": "सभी लिंक जांच 100% आपके ब्राउज़र में स्थानीय रूप से चलती हैं।",
    "settings.privacy2": "DEFENDER आपके द्वारा जांचे गए URL किसी बाहरी सर्वर पर नहीं भेजता।",
    "settings.privacy3": "DEFENDER आपका ब्राउज़िंग इतिहास, पासवर्ड या कुकीज़ ट्रैक नहीं करता।",
    "settings.privacy4": "केवल आपके द्वारा जांचे गए लिंक (अधिकतम 20) स्थानीय स्टोरेज में सहेजे जाते हैं।",
    "settings.dataTitle": "डेटा प्रबंधन",
    "settings.dataText": "इस ब्राउज़र से सभी स्थानीय रूप से सहेजी गई वेबसाइट जांच हटाएं।",
    "settings.clearHistoryBtn": "स्कैन इतिहास साफ़ करें",
    "settings.confirmPrompt": "सभी सहेजे गए स्कैन हटाएं?",
    "settings.clearedMsg": "सभी स्थानीय स्कैन इतिहास साफ़ कर दिया गया है।",
    "settings.versionTitle": "संस्करण जानकारी",
    "settings.versionLabel": "चरण 2.6",

    "rule.OBFUSCATED_IP_ADDRESS.title": "छिपा हुआ IP पता प्रारूप",
    "rule.OBFUSCATED_IP_ADDRESS.desc":
      "यह लिंक सामान्य डोमेन के बजाय असामान्य संख्या, हेक्स या ऑक्टल प्रारूप में IP पते को छिपाता है।",
    "rule.IP_HOSTNAME_LOCAL.title": "स्थानीय IP पता उपयोग किया गया",
    "rule.IP_HOSTNAME_LOCAL.desc": "यह लिंक किसी सार्वजनिक डोमेन के बजाय स्थानीय नेटवर्क IP पर जाता है।",
    "rule.IP_HOSTNAME_PUBLIC.title": "डोमेन के बजाय IP पते का उपयोग",
    "rule.IP_HOSTNAME_PUBLIC.desc": "असली वेबसाइटें आमतौर पर कच्चे IP पते के बजाय पहचानने योग्य डोमेन का उपयोग करती हैं।",
    "rule.MIXED_SCRIPT_HOMOGRAPH.title": "मिश्रित-लिपि नकली डोमेन",
    "rule.MIXED_SCRIPT_HOMOGRAPH.desc":
      "यह वेब पता किसी विश्वसनीय साइट की नकल करने के लिए अलग-अलग लिपियों के अक्षरों को मिलाता है।",
    "rule.CONFUSABLE_BRAND_HOMOGRAPH.title": "प्रसिद्ध ब्रांड जैसा दिखने वाला डोमेन",
    "rule.CONFUSABLE_BRAND_HOMOGRAPH.desc":
      "यह डोमेन दिखने में समान अक्षरों का उपयोग करके किसी प्रसिद्ध ब्रांड की नकल करता है।",
    "rule.PUNYCODE_DOMAIN.title": "अंतर्राष्ट्रीय (Punycode) डोमेन",
    "rule.PUNYCODE_DOMAIN.desc":
      "यह वेब पता Punycode (xn--) में गैर-अंग्रेजी अक्षरों का उपयोग करता है। स्पेलिंग ध्यान से जांचें।",
    "rule.MISLEADING_SUBDOMAIN.title": "भ्रामक डोमेन संरचना",
    "rule.MISLEADING_SUBDOMAIN.desc":
      "यह पता असली डोमेन से पहले किसी परिचित ब्रांड या डोमेन शब्द को सबडोमेन में रखता है।",
    "rule.TYPOSQUATTING_BRAND.title": "ब्रांड की संभावित नकली स्पेलिंग",
    "rule.TYPOSQUATTING_BRAND.desc":
      "इस डोमेन की स्पेलिंग किसी प्रसिद्ध ब्रांड से मिलती-जुलती है, जो फ़िशिंग लिंक में आम है।",
    "rule.BRAND_IN_PATH_MISMATCH.title": "असंबंधित डोमेन के पथ में ब्रांड नाम",
    "rule.BRAND_IN_PATH_MISMATCH.desc":
      "लिंक के पथ में किसी प्रसिद्ध ब्रांड का नाम है, लेकिन मुख्य डोमेन उससे संबंधित नहीं है।",
    "rule.EXCESSIVE_HYPHENS.title": "असामान्य रूप से अधिक हाइफ़न वाला डोमेन",
    "rule.EXCESSIVE_HYPHENS.desc": "मुख्य डोमेन में कई हाइफ़न हैं, जो अस्थायी फ़िशिंग डोमेन में आम है।",
    "rule.EXCESSIVE_SUBDOMAINS.title": "बहुत अधिक सबडोमेन",
    "rule.EXCESSIVE_SUBDOMAINS.desc": "इस पते में कई सबडोमेन हैं जो असली डोमेन को छिपा सकते हैं।",
    "rule.LONG_HOSTNAME.title": "असामान्य रूप से लंबा डोमेन नाम",
    "rule.LONG_HOSTNAME.desc": "डोमेन नाम स्वयं असामान्य रूप से लंबा है।",
    "rule.HIGH_ENTROPY_DOMAIN.title": "अनियमित दिखने वाला डोमेन नाम",
    "rule.HIGH_ENTROPY_DOMAIN.desc": "डोमेन नाम अक्षरों और संख्याओं का अनियमित मिश्रण लगता है।",
    "rule.VERY_LONG_URL.title": "असामान्य रूप से लंबा वेब पता",
    "rule.VERY_LONG_URL.desc": "बहुत लंबे लिंक का उपयोग कभी-कभी रीडायरेक्ट छिपाने के लिए किया जाता है।",
    "rule.LONG_URL.title": "लंबा वेब पता",
    "rule.LONG_URL.desc": "यह लिंक काफी लंबा है; मुख्य डोमेन नाम ध्यान से जांचें।",
    "rule.AT_SYMBOL_IN_AUTHORITY.title": 'वेब पते में संदिग्ध "@" चिह्न',
    "rule.AT_SYMBOL_IN_AUTHORITY.desc":
      'ब्राउज़र "@" से पहले के हिस्से को अनदेखा करते हैं और उसके बाद वाले डोमेन को खोलते हैं।',
    "rule.DOUBLE_ENCODED_URL.title": "URL में दोहरी एन्कोडिंग",
    "rule.DOUBLE_ENCODED_URL.desc": "इस लिंक के हिस्से कई बार एन्कोड किए गए हैं, जो गंतव्य को छिपा सकते हैं।",
    "rule.HEAVY_URL_ENCODING.title": "अधिक URL एन्कोडिंग",
    "rule.HEAVY_URL_ENCODING.desc": "इस लिंक में कई एन्कोडेड अक्षर हैं जो इसे पढ़ना कठिन बनाते हैं।",
    "rule.PATH_DOUBLE_SLASH.title": "पथ में असामान्य दोहरे स्लैश",
    "rule.PATH_DOUBLE_SLASH.desc": "पते में अतिरिक्त स्लैश (//) हैं जिनका उपयोग रीडायरेक्ट ट्रिक्स में हो सकता है।",
    "rule.SUSPICIOUS_REDIRECT_TARGET.title": "संदिग्ध छिपा हुआ रीडायरेक्ट लक्ष्य",
    "rule.SUSPICIOUS_REDIRECT_TARGET.desc": "इस लिंक में एक रीडायरेक्ट पैरामीटर है जो संदिग्ध बाहरी लक्ष्य पर जाता है।",
    "rule.EXTERNAL_REDIRECT_PARAM.title": "बाहरी रीडायरेक्ट पैरामीटर",
    "rule.EXTERNAL_REDIRECT_PARAM.desc": "इस लिंक में एक रीडायरेक्ट पैरामीटर है जो किसी अन्य वेबसाइट पर जाता है।",
    "rule.MULTIPLE_SENSITIVE_KEYWORDS.title": "कई खाता या तात्कालिकता शब्द",
    "rule.MULTIPLE_SENSITIVE_KEYWORDS.desc": "लिंक में कई खाता या तात्कालिकता वाले शब्द जुड़े हैं जो फ़िशिंग में आम हैं।",
    "rule.PAIR_SENSITIVE_KEYWORDS.title": "खाता-संबंधित शब्दों का संयोजन",
    "rule.PAIR_SENSITIVE_KEYWORDS.desc": "लिंक में कई खाता-संबंधित शब्द हैं; लॉगिन से पहले डोमेन जांचें।",
    "rule.UNENCRYPTED_HTTP.title": "असुरक्षित HTTP कनेक्शन",
    "rule.UNENCRYPTED_HTTP.desc": "यह लिंक HTTPS के बजाय HTTP का उपयोग करता है, इसलिए डेटा एन्क्रिप्टेड नहीं है।",
    "rule.DEV_PORT_NUMBER.title": "गैर-मानक पोर्ट",
    "rule.DEV_PORT_NUMBER.desc": "यह लिंक गैर-मानक पोर्ट का उपयोग करता है।",
    "rule.UNUSUAL_PORT_NUMBER.title": "असामान्य पोर्ट नंबर",
    "rule.UNUSUAL_PORT_NUMBER.desc": "यह लिंक मानक वेब पोर्ट (80 या 443) के बजाय असामान्य पोर्ट का उपयोग करता है।",
    "rule.HIGHER_RISK_TLD.title": "आमतौर पर दुरुपयोग किया जाने वाला डोमेन अंत",
    "rule.HIGHER_RISK_TLD.desc": "यह डोमेन अंत अक्सर स्पैम या फ़िशिंग अभियानों में उपयोग किया जाता है।",
    "rule.URL_SHORTENER.title": "छोटा किया गया वेब लिंक",
    "rule.URL_SHORTENER.desc": "यह लिंक URL शॉर्टनर का उपयोग करता है जो अंतिम वेबसाइट को छिपाता है।",

    "download.unexpectedTitle": "DEFENDER: अप्रत्याशित डाउनलोड मिला",
    "download.startedTitle": "DEFENDER — डाउनलोड शुरू हुआ",
    "download.completedTitle": "DEFENDER: डाउनलोड पूरा हुआ",
    "download.failedTitle": "DEFENDER: डाउनलोड स्कैन अधूरा",
    "download.statusPending": "स्कैन लंबित",
    "download.statusUnknown": "स्कैन नहीं हुआ (एजेंट अनुपलब्ध)",
    "download.statusSkipped": "श्रेणी नीति द्वारा छोड़ा गया",
    "download.skippedBody":
      "डाउनलोड पूरा हुआ — केवल सूचना। नीति के अनुसार सुरक्षा स्कैन छोड़ा गया।",
    "download.completedRiskPrefix": "डाउनलोड जांच पूरी हुई। जोखिम:",
    "download.suspiciousStartupBody":
      "संभावित संदिग्ध स्टार्टअप-संबंधी कमांड मिले। चलाने से पहले इस फ़ाइल की समीक्षा करें।",
    "download.cancelledBody": "डाउनलोड रद्द किया गया।",
    "download.interruptedBody": "डाउनलोड पूरा होने से पहले बाधित हो गया।",
    "download.unknownSize": "अज्ञात आकार",

    "settings.scanPrefsTitle": "डाउनलोड स्कैन प्राथमिकताएं",
    "settings.scanPrefsDesc":
      "चुनें कि DEFENDER को किन डाउनलोड फ़ाइल श्रेणियों को स्कैन करना चाहिए। संदिग्ध छद्मवेश और डबल एक्सटेंशन हमेशा जांचे जाते हैं।",
    "settings.scanPrefsSaved": "डाउनलोड स्कैन प्राथमिकताएं सहेजी गईं।",
    "settings.pref.documents": "दस्तावेज़ (PDF, Office, RTF)",
    "settings.pref.executables": "निष्पादन योग्य फ़ाइलें (EXE, DLL, MSI, SYS, SCR)",
    "settings.pref.scripts": "स्क्रिप्ट्स (JS, VBS, BAT, CMD, PS1, PY, SH)",
    "settings.pref.archives": "आर्काइव (ZIP, RAR, 7Z, TAR, GZ)",
    "settings.pref.androidPackages": "एंड्रॉइड पैकेज (APK)",
    "settings.pref.images": "चित्र (JPG, PNG, GIF, BMP, WEBP, TIFF, SVG)",
    "settings.pref.audio": "ऑडियो (MP3, WAV, AAC, FLAC, OGG, M4A, WMA)",
    "settings.pref.videos": "वीडियो (MP4, MKV, AVI, MOV, WEBM, WMV, MPEG)",
    "settings.pref.downloadNotifications": "एकल डाउनलोड सूचना दिखाएं",
    "settings.pref.suspiciousWarnings": "संदिग्ध डाउनलोड चेतावनियां दिखाएं",
    "nav.quarantine": "क्वारंटीन",
    "quarantine.title": "क्वारंटीन और फ़ाइल प्रबंधन",
    "quarantine.subtitle": "यहाँ भेजी गई संदिग्ध फ़ाइलें स्थानीय रूप से अलग रखी जाती हैं और अनजाने में चलाई नहीं जा सकतीं।",
    "quarantine.refreshBtn": "रीफ्रेश करें",
    "quarantine.candidatesTitle": "क्वारंटीन के लिए चिह्नित डाउनलोड",
    "quarantine.candidatesEmpty": "क्वारंटीन के लिए कोई चिह्नित डाउनलोड प्रतीक्षा में नहीं है।",
    "quarantine.vaultTitle": "क्वारंटीन की गई फ़ाइलें",
    "quarantine.emptyTitle": "कोई क्वारंटीन फ़ाइल नहीं",
    "quarantine.emptyText": "आपके द्वारा क्वारंटीन की गई फ़ाइलें यहाँ उनके SHA-256 हैश, स्कैन परिणाम और पुनर्स्थापन/हटाने के विकल्पों के साथ दिखाई देंगी।",
    "quarantine.labelCategory": "श्रेणी",
    "quarantine.labelSize": "फ़ाइल आकार",
    "quarantine.labelSha": "SHA-256",
    "quarantine.labelDownloadDate": "डाउनलोड दिनांक",
    "quarantine.labelQuarantineDate": "क्वारंटीन दिनांक",
    "quarantine.quarantineBtn": "फ़ाइल क्वारंटीन करें",
    "quarantine.restoreBtn": "पुनर्स्थापित करें",
    "quarantine.deleteBtn": "स्थायी रूप से हटाएं",
    "quarantine.confirmQuarantine": "क्या इस फ़ाइल को सुरक्षित स्थानीय क्वारंटीन में भेजें?",
    "quarantine.confirmRestore": "क्या इस फ़ाइल को इसके मूल फ़ोल्डर में पुनर्स्थापित करें?",
    "quarantine.confirmRestoreUnresolved": "चेतावनी: इस फ़ाइल में अनसुलझे सुरक्षा संकेत हैं। केवल तभी पुनर्स्थापित करें जब आप इस पर भरोसा करते हों।",
    "quarantine.confirmDelete": "चेतावनी: स्थायी रूप से हटाने को पूर्ववत नहीं किया जा सकता। क्या इस क्वारंटीन फ़ाइल को हटाएं?",
    "quarantine.quarantineSuccess": "फ़ाइल सुरक्षित क्वारंटीन में भेज दी गई और सत्यापित की गई।",
    "quarantine.restoreSuccess": "फ़ाइल सत्यापित और पुनर्स्थापित की गई।",
    "quarantine.deleteSuccess": "क्वारंटीन फ़ाइल स्थायी रूप से हटा दी गई।",
    "quarantine.actionError": "क्वारंटीन कार्रवाई विफल रही।",
    "quarantine.agentUnavailable": "स्थानीय DEFENDER एजेंट उपलब्ध नहीं है।",
    "settings.pref.clamavEnabled": "इंस्टॉल होने पर स्थानीय ClamAV एंटीवायरस का उपयोग करें",
    "settings.clamavStatusLabel": "स्थानीय ClamAV स्थिति:",
    "settings.clamavInstalled": "इंस्टॉल है",
    "settings.clamavNotInstalled": "इंस्टॉल नहीं है (वैकल्पिक)",
    "settings.clamavAgentUnavailable": "स्थानीय एजेंट उपलब्ध नहीं है"
  },

  te: {
    "status.ready": "లోకల్ తనిఖీ సిద్ధం",
    "nav.home": "హోమ్",
    "nav.history": "చరిత్ర",
    "nav.settings": "సెట్టింగ్‌లు",

    "popup.heading": "వెబ్‌సైట్‌ను తనిఖీ చేయండి",
    "popup.subtitle": "అనుమానాస్పద లక్షణాలను తనిఖీ చేయడానికి లింక్‌ను ఇక్కడ పేస్ట్ చేయండి.",
    "popup.placeholder": "https://example.com",
    "popup.clearInputAria": "URL ను క్లియర్ చేయండి",
    "popup.checkBtn": "వెబ్‌సైట్ తనిఖీ చేయండి",
    "popup.indicatorsHeading": "గుర్తించిన హెచ్చరిక సంకేతాలు",
    "popup.noFindings": "లోకల్ తనిఖీలో స్పష్టమైన అనుమానాస్పద నమూనాలు కనిపించలేదు.",
    "popup.recommendedActionHeading": "సూచించిన చర్య",
    "popup.destinationDomain": "అసలు డొమైన్:",
    "popup.riskScore": "ప్రమాద స్కోరు:",
    "popup.riskContribution": "ప్రమాద వాటా:",
    "popup.points": "పాయింట్లు",
    "popup.evidenceLabel": "ఆధారం:",

    "severity.weak": "తక్కువ",
    "severity.moderate": "మధ్యస్థం",
    "severity.strong": "తీవ్రమైన",

    "risk.LOW_CONCERN.label": "తక్కువ ఆందోళన (LOW CONCERN)",
    "risk.LOW_CONCERN.summary": "స్పష్టమైన హెచ్చరిక సంకేతాలు ఏవీ కనిపించలేదు.",
    "risk.LOW_CONCERN.action":
      "సాధారణ జాగ్రత్తతో కొనసాగండి. లాగిన్ అయ్యే ముందు లేదా వ్యక్తిగత వివరాలు ఇచ్చే ముందు వెబ్ చిరునామాను తప్పకుండా తనిఖీ చేయండి.",

    "risk.MEDIUM_CONCERN.label": "మధ్యస్థ ఆందోళన (MEDIUM CONCERN)",
    "risk.MEDIUM_CONCERN.summary": "కొన్ని అనుమానాస్పద లక్షణాలు కనిపించాయి. జాగ్రత్తగా ఉండండి.",
    "risk.MEDIUM_CONCERN.action":
      "వ్యక్తిగత వివరాలు నమోదు చేసే ముందు వెబ్‌సైట్ చిరునామాను జాగ్రత్తగా పరిశీలించి, నమ్మకమైన బుక్‌మార్క్ లేదా అధికారిక సెర్చ్ ద్వారా నిర్ధారించుకోండి.",

    "risk.HIGH_CONCERN.label": "అధిక ఆందోళన (HIGH CONCERN)",
    "risk.HIGH_CONCERN.summary":
      "అనేక ముఖ్యమైన హెచ్చరిక సంకేతాలు గుర్తించబడ్డాయి. సున్నితమైన సమాచారం ఇవ్వకండి.",
    "risk.HIGH_CONCERN.action":
      "ఈ పేజీలో పాస్‌వర్డ్‌లు, చెల్లింపు వివరాలు లేదా వ్యక్తిగత సమాచారం నమోదు చేయకండి. పేజీని మూసివేసి, అధికారిక మూలం ద్వారా సైట్‌ను నిర్ధారించుకోండి.",

    "incident.heading": "నేను ఇప్పుడు ఏమి చేయాలి?",
    "incident.item1": "పాస్‌వర్డ్‌లు, OTPలు లేదా చెల్లింపు వివరాలు నమోదు చేయకండి.",
    "incident.item2": "అనుమానాస్పద పేజీని వెంటనే మూసివేయండి.",
    "incident.item3": "మీరు ఇప్పటికే పాస్‌వర్డ్ ఇచ్చి ఉంటే, నేరుగా అధికారిక వెబ్‌సైట్‌కు వెళ్లి మార్చండి.",
    "incident.item4": "బ్యాంక్, కార్డ్ లేదా UPI వివరాలు బహిర్గతమైతే వెంటనే మీ బ్యాంక్‌ను సంప్రదించండి.",
    "incident.item5": "భారత సైబర్ క్రైమ్ హెల్ప్‌లైన్: 1930",
    "incident.item6": "అధికారిక ఫిర్యాదు పోర్టల్: https://cybercrime.gov.in/",

    "disclaimer.title": "గుర్తుంచుకోండి",
    "disclaimer.1": "తక్కువ ఆందోళన అంటే వెబ్‌సైట్ పూర్తిగా సురక్షితమని హామీ కాదు.",
    "disclaimer.2": "HTTPS ఎన్‌క్రిప్షన్ ఉన్నంత మాత్రాన వెబ్‌సైట్ అసలైనదని గ్యారంటీ కాదు.",
    "disclaimer.3": "లోకల్ నియమాల ఆధారిత విశ్లేషణ ప్రతి ఫిషింగ్ దాడిని గుర్తించలేకపోవచ్చు.",
    "disclaimer.4": "అనుమానాస్పద సంకేతం కనిపించినంత మాత్రాన అది ఖచ్చితంగా హానికరమని కాదు.",

    "error.INVALID_INPUT": "దయచేసి వెబ్‌సైట్ చిరునామాను నమోదు చేయండి.",
    "error.EMPTY_INPUT": "తనిఖీ చేయడానికి దయచేసి వెబ్‌సైట్ చిరునామాను నమోదు చేయండి.",
    "error.INPUT_TOO_LONG": "ఈ వెబ్ చిరునామా చాలా పొడవుగా ఉంది (గరిష్టంగా 4096 అక్షరాలు).",
    "error.MALFORMED_URL": "ఇది సరైన వెబ్‌సైట్ చిరునామాలా కనిపించడం లేదు (ఉదా: https://example.com).",
    "error.UNSUPPORTED_SCHEME":
      "ఈ లింక్ రకం మద్దతు లేదు. కేవలం HTTP మరియు HTTPS వెబ్ చిరునామాలు మాత్రమే తనిఖీ చేయగలరు.",
    "error.MISSING_HOSTNAME": "వెబ్ చిరునామాలో వెబ్‌సైట్ డొమైన్ పేరు లేదు.",

    "contextMenu.title": "DEFENDER తో ఈ లింక్‌ను తనిఖీ చేయండి",

    "history.title": "లోకల్ స్కాన్ చరిత్ర",
    "history.subtitle":
      "మీరు తనిఖీ చేసిన ఇటీవలి 20 వెబ్‌సైట్లు ఇక్కడ కనిపిస్తాయి. ఇవి ఈ పరికరంలో మాత్రమే నిల్వ చేయబడతాయి.",
    "history.clearBtn": "చరిత్రను క్లియర్ చేయండి",
    "history.confirmPrompt": "సేవ్ చేసిన అన్ని స్కాన్‌లను తొలగించాలా?",
    "history.confirmBtn": "నిర్ధారించండి",
    "history.cancelBtn": "రద్దు చేయండి",
    "history.emptyTitle": "ఇంకా స్కాన్‌లు నమోదు కాలేదు",
    "history.emptyText":
      "మీరు DEFENDER పాప్‌అప్ ద్వారా వెబ్‌సైట్ లింక్‌ను తనిఖీ చేసినప్పుడు, మీ ఇటీవలి తనిఖీలు ఇక్కడ కనిపిస్తాయి.",
    "history.clearedMsg": "లోకల్ స్కాన్ చరిత్ర క్లియర్ చేయబడింది.",
    "history.loadError": "లోకల్ స్కాన్ చరిత్రను లోడ్ చేయడం సాధ్యం కాలేదు.",
    "history.clearError": "స్కాన్ చరిత్రను క్లియర్ చేయడం విఫలమైంది.",

    "settings.title": "సెట్టింగ్‌లు & సమాచారం",
    "settings.subtitle": "DEFENDER ఎలా పనిచేస్తుందో తెలుసుకోండి మరియు మీ లోకల్ డేటాను నిర్వహించండి.",
    "settings.languageTitle": "భాష (Language)",
    "settings.languageDesc": "హెచ్చరికలు మరియు మెనూల కోసం మీకు నచ్చిన భాషను ఎంచుకోండి.",
    "settings.languageLabel": "ప్రదర్శన భాష",
    "settings.languageSaved": "భాష ప్రాధాన్యత సేవ్ చేయబడింది.",
    "settings.aboutTitle": "DEFENDER గురించి",
    "settings.aboutText":
      "DEFENDER అనేది సాధారణ ఇంటర్నెట్ వినియోగదారులు అనుమానాస్పద వెబ్‌సైట్ లింక్‌లను గుర్తించడంలో సహాయపడే గోప్యత-మొదటి బ్రౌజర్ భద్రతా ఎక్స్‌టెన్షన్.",
    "settings.howTitle": "రక్షణ ఎలా పనిచేస్తుంది",
    "settings.howText1":
      "మీరు లింక్ పేస్ట్ చేసి వెబ్‌సైట్ తనిఖీ చేయండి నొక్కినప్పుడు, DEFENDER మీ బ్రౌజర్‌లోనే IP చిరునామాలు, Punycode నకిలీ డొమైన్‌లు, తప్పుదారి పట్టించే సబ్‌డొమైన్‌లు, అసాధారణ పోర్ట్‌లు మరియు అనుమానాస్పద పదాలను తనిఖీ చేస్తుంది.",
    "settings.howText2":
      "ముఖ్యమైన పరిమితులు: లోకల్ నియమాల ఆధారిత విశ్లేషణ ప్రతి ఫిషింగ్ సైట్‌ను గుర్తించలేకపోవచ్చు; తక్కువ ఆందోళన లేదా HTTPS అంటే సైట్ సురక్షితమని హామీ కాదు.",
    "settings.privacyTitle": "గోప్యత",
    "settings.privacy1": "అన్ని లింక్ తనిఖీలు 100% మీ బ్రౌజర్‌లోనే లోకల్‌గా నడుస్తాయి.",
    "settings.privacy2": "మీరు తనిఖీ చేసిన URLలను DEFENDER బయటి సర్వర్లకు పంపదు.",
    "settings.privacy3": "DEFENDER మీ బ్రౌజింగ్ చరిత్ర, పాస్‌వర్డ్‌లు లేదా కుకీలను ట్రాక్ చేయదు.",
    "settings.privacy4": "మీరు తనిఖీ చేసిన లింక్‌లు మాత్రమే (గరిష్టంగా 20) లోకల్ స్టోరేజ్‌లో సేవ్ చేయబడతాయి.",
    "settings.dataTitle": "డేటా నిర్వహణ",
    "settings.dataText": "ఈ బ్రౌజర్ నుండి సేవ్ చేసిన అన్ని వెబ్‌సైట్ తనిఖీలను తొలగించండి.",
    "settings.clearHistoryBtn": "స్కాన్ చరిత్రను క్లియర్ చేయండి",
    "settings.confirmPrompt": "సేవ్ చేసిన అన్ని స్కాన్‌లను తొలగించాలా?",
    "settings.clearedMsg": "అన్ని లోకల్ స్కాన్ చరిత్ర క్లియర్ చేయబడింది.",
    "settings.versionTitle": "వెర్షన్ సమాచారం",
    "settings.versionLabel": "దశ 2.6",

    "rule.OBFUSCATED_IP_ADDRESS.title": "దాచిన IP చిరునామా ఆకృతి",
    "rule.OBFUSCATED_IP_ADDRESS.desc":
      "ఈ లింక్ సాధారణ డొమైన్‌కు బదులుగా అసాధారణ సంఖ్య, హెక్స్ లేదా ఆక్టల్ రూపంలో IP చిరునామాను దాచిపెడుతుంది.",
    "rule.IP_HOSTNAME_LOCAL.title": "లోకల్ IP చిరునామా ఉపయోగించబడింది",
    "rule.IP_HOSTNAME_LOCAL.desc": "ఈ లింక్ పబ్లిక్ డొమైన్‌కు బదులుగా లోకల్ నెట్‌వర్క్ IPకి వెళుతుంది.",
    "rule.IP_HOSTNAME_PUBLIC.title": "డొమైన్ పేరుకు బదులుగా IP చిరునామా",
    "rule.IP_HOSTNAME_PUBLIC.desc": "అసలైన వెబ్‌సైట్‌లు సాధారణంగా IP చిరునామాకు బదులుగా గుర్తించదగిన డొమైన్ పేరును ఉపయోగిస్తాయి.",
    "rule.MIXED_SCRIPT_HOMOGRAPH.title": "మిశ్రమ అక్షరాల నకిలీ డొమైన్",
    "rule.MIXED_SCRIPT_HOMOGRAPH.desc":
      "నమ్మకమైన సైట్‌ను అనుకరించడానికి ఈ చిరునామా వేర్వేరు లిపుల అక్షరాలను కలుపుతుంది.",
    "rule.CONFUSABLE_BRAND_HOMOGRAPH.title": "ప్రముఖ బ్రాండ్‌లా కనిపించే డొమైన్",
    "rule.CONFUSABLE_BRAND_HOMOGRAPH.desc":
      "ఈ డొమైన్ ఒక ప్రముఖ బ్రాండ్ పేరును పోలిన అక్షరాలను ఉపయోగిస్తుంది.",
    "rule.PUNYCODE_DOMAIN.title": "అంతర్జాతీయ (Punycode) డొమైన్",
    "rule.PUNYCODE_DOMAIN.desc":
      "ఈ చిరునామా Punycode (xn--) లో ఆంగ్లేతర అక్షరాలను ఉపయోగిస్తుంది. స్పెల్లింగ్ జాగ్రత్తగా చూసుకోండి.",
    "rule.MISLEADING_SUBDOMAIN.title": "తప్పుదారి పట్టించే డొమైన్ నిర్మాణం",
    "rule.MISLEADING_SUBDOMAIN.desc":
      "అసలు డొమైన్‌కు ముందు తెలిసిన బ్రాండ్ లేదా డొమైన్ పదాన్ని సబ్‌డొమైన్‌లో ఉంచింది.",
    "rule.TYPOSQUATTING_BRAND.title": "బ్రాండ్ పేరును పోలిన తప్పు స్పెల్లింగ్",
    "rule.TYPOSQUATTING_BRAND.desc":
      "ఈ డొమైన్ స్పెల్లింగ్ ప్రముఖ బ్రాండ్‌ను పోలి ఉంది; ఇది ఫిషింగ్ లింక్‌లలో సాధారణం.",
    "rule.BRAND_IN_PATH_MISMATCH.title": "సంబంధం లేని డొమైన్ పాత్‌లో బ్రాండ్ పేరు",
    "rule.BRAND_IN_PATH_MISMATCH.desc":
      "లింక్ పాత్‌లో ప్రముఖ బ్రాండ్ పేరు ఉంది, కానీ ప్రధాన డొమైన్ దానికి సంబంధించినది కాదు.",
    "rule.EXCESSIVE_HYPHENS.title": "అధిక హైఫన్‌లు ఉన్న డొమైన్ పేరు",
    "rule.EXCESSIVE_HYPHENS.desc": "ప్రధాన డొమైన్‌లో చాలా హైఫన్‌లు ఉన్నాయి; ఇది నకిలీ ఫిషింగ్ డొమైన్‌లలో సాధారణం.",
    "rule.EXCESSIVE_SUBDOMAINS.title": "అధిక సంఖ్యలో సబ్‌డొమైన్‌లు",
    "rule.EXCESSIVE_SUBDOMAINS.desc": "ఈ చిరునామాలో అసలు డొమైన్‌ను దాచేలా చాలా సబ్‌డొమైన్‌లు ఉన్నాయి.",
    "rule.LONG_HOSTNAME.title": "అసాధారణంగా పొడవైన డొమైన్ పేరు",
    "rule.LONG_HOSTNAME.desc": "డొమైన్ పేరు అసాధారణంగా పొడవుగా ఉంది.",
    "rule.HIGH_ENTROPY_DOMAIN.title": "యాదృచ్ఛికంగా కనిపించే డొమైన్ పేరు",
    "rule.HIGH_ENTROPY_DOMAIN.desc": "డొమైన్ పేరు అక్షరాలు మరియు అంకెల యాదృచ్ఛిక కలయికలా ఉంది.",
    "rule.VERY_LONG_URL.title": "అసాధారణంగా పొడవైన వెబ్ చిరునామా",
    "rule.VERY_LONG_URL.desc": "రీడైరెక్ట్‌లను దాచడానికి కొన్నిసార్లు చాలా పొడవైన లింక్‌లను ఉపయోగిస్తారు.",
    "rule.LONG_URL.title": "పొడవైన వెబ్ చిరునామా",
    "rule.LONG_URL.desc": "ఈ లింక్ పొడవుగా ఉంది; ప్రధాన డొమైన్ పేరును జాగ్రత్తగా తనిఖీ చేయండి.",
    "rule.AT_SYMBOL_IN_AUTHORITY.title": 'వెబ్ చిరునామాలో అనుమానాస్పద "@" గుర్తు',
    "rule.AT_SYMBOL_IN_AUTHORITY.desc":
      'బ్రౌజర్‌లు "@" ముందు భాగాన్ని వదిలేసి, దాని తర్వాత ఉన్న డొమైన్‌ను తెరుస్తాయి.',
    "rule.DOUBLE_ENCODED_URL.title": "URL లో డబుల్-ఎన్‌కోడింగ్ అక్షరాలు",
    "rule.DOUBLE_ENCODED_URL.desc": "ఈ లింక్ భాగాలు పలుమార్లు ఎన్‌కోడ్ చేయబడ్డాయి; ఇది గమ్యాన్ని దాచవచ్చు.",
    "rule.HEAVY_URL_ENCODING.title": "అధిక URL ఎన్‌కోడింగ్",
    "rule.HEAVY_URL_ENCODING.desc": "ఈ లింక్‌లో చదవడానికి కష్టంగా ఉండే అనేక ఎన్‌కోడ్ చేసిన అక్షరాలు ఉన్నాయి.",
    "rule.PATH_DOUBLE_SLASH.title": "పాత్‌లో అసాధారణ డబుల్ స్లాష్‌లు",
    "rule.PATH_DOUBLE_SLASH.desc": "వెబ్ చిరునామాలో అదనపు స్లాష్‌లు (//) ఉన్నాయి.",
    "rule.SUSPICIOUS_REDIRECT_TARGET.title": "అనుమానాస్పద దాచిన రీడైరెక్ట్ గమ్యం",
    "rule.SUSPICIOUS_REDIRECT_TARGET.desc": "ఈ లింక్ అనుమానాస్పద బాహ్య గమ్యానికి మళ్ళించే పారామీటర్‌ను కలిగి ఉంది.",
    "rule.EXTERNAL_REDIRECT_PARAM.title": "బాహ్య రీడైరెక్ట్ పారామీటర్",
    "rule.EXTERNAL_REDIRECT_PARAM.desc": "ఈ లింక్ మరో వెబ్‌సైట్‌కు మళ్ళించే పారామీటర్‌ను కలిగి ఉంది.",
    "rule.MULTIPLE_SENSITIVE_KEYWORDS.title": "అనేక ఖాతా లేదా అత్యవసర పదాలు",
    "rule.MULTIPLE_SENSITIVE_KEYWORDS.desc": "ఫిషింగ్ లింక్‌లలో కనిపించే అనేక ఖాతా మరియు అత్యవసర పదాలు ఇందులో ఉన్నాయి.",
    "rule.PAIR_SENSITIVE_KEYWORDS.title": "ఖాతా-సంబంధిత పదాల కలయిక",
    "rule.PAIR_SENSITIVE_KEYWORDS.desc": "ఈ లింక్‌లో ఖాతా-సంబంధిత పదాలు ఉన్నాయి; సైన్ ఇన్ ముందు డొమైన్ తనిఖీ చేయండి.",
    "rule.UNENCRYPTED_HTTP.title": "ఎన్‌క్రిప్ట్ చేయని HTTP కనెక్షన్",
    "rule.UNENCRYPTED_HTTP.desc": "ఈ లింక్ HTTPS కు బదులుగా HTTP ఉపయోగిస్తుంది; పంపే సమాచారం ఎన్‌క్రిప్ట్ కాదు.",
    "rule.DEV_PORT_NUMBER.title": "నాన్-స్టాండర్డ్ పోర్ట్",
    "rule.DEV_PORT_NUMBER.desc": "ఈ లింక్ సాధారణ వెబ్ పోర్ట్ కాకుండా వేరే పోర్ట్ ఉపయోగిస్తుంది.",
    "rule.UNUSUAL_PORT_NUMBER.title": "అసాధారణ పోర్ట్ నంబర్",
    "rule.UNUSUAL_PORT_NUMBER.desc": "ఈ లింక్ ప్రామాణిక వెబ్ పోర్ట్‌లకు (80 లేదా 443) బదులుగా అసాధారణ పోర్ట్ ఉపయోగిస్తుంది.",
    "rule.HIGHER_RISK_TLD.title": "తరచుగా దుర్వినియోగం అయ్యే డొమైన్ ముగింపు",
    "rule.HIGHER_RISK_TLD.desc": "ఈ డొమైన్ ముగింపు స్పామ్ లేదా ఫిషింగ్ ప్రచారాలలో తరచుగా కనిపిస్తుంది.",
    "rule.URL_SHORTENER.title": "కుదించిన వెబ్ లింక్",
    "rule.URL_SHORTENER.desc": "ఈ లింక్ చివరి వెబ్‌సైట్‌ను దాచే URL షార్ట్‌నర్‌ను ఉపయోగిస్తుంది.",

    "download.unexpectedTitle": "DEFENDER: అనుకోని డౌన్‌లోడ్ గుర్తించబడింది",
    "download.startedTitle": "DEFENDER — డౌన్‌లోడ్ ప్రారంభమైంది",
    "download.completedTitle": "DEFENDER: డౌన్‌లోడ్ పూర్తయింది",
    "download.failedTitle": "DEFENDER: డౌన్‌లోడ్ స్కాన్ అసంపూర్తి",
    "download.statusPending": "స్కాన్ పెండింగ్‌లో ఉంది",
    "download.statusUnknown": "స్కాన్ కాలేదు (ఏజెంట్ అందుబాటులో లేదు)",
    "download.statusSkipped": "వర్గ విధానం ప్రకారం దాటవేయబడింది",
    "download.skippedBody":
      "డౌన్‌లోడ్ పూర్తయింది — సమాచారం మాత్రమే. విధానం ప్రకారం భద్రతా స్కాన్ దాటవేయబడింది.",
    "download.completedRiskPrefix": "డౌన్‌లోడ్ తనిఖీ పూర్తయింది. ప్రమాదం:",
    "download.suspiciousStartupBody":
      "అనుమానాస్పద స్టార్టప్-సంబంధిత ఆదేశాలు గుర్తించబడ్డాయి. అమలు చేసే ముందు ఈ ఫైల్‌ను పరిశీలించండి.",
    "download.cancelledBody": "డౌన్‌లోడ్ రద్దు చేయబడింది.",
    "download.interruptedBody": "డౌన్‌లోడ్ పూర్తయ్యేలోపు నిలిచిపోయింది.",
    "download.unknownSize": "తెలియని పరిమాణం",

    "settings.scanPrefsTitle": "డౌన్‌లోడ్ స్కాన్ ప్రాధాన్యతలు",
    "settings.scanPrefsDesc":
      "DEFENDER స్థానికంగా ఏ డౌన్‌లోడ్ ఫైల్ వర్గాలను స్కాన్ చేయాలో ఎంచుకోండి. అనుమానాస్పద మారువేషాలు మరియు డబుల్ ఎక్స్‌టెన్షన్‌లు ఎల్లప్పుడూ తనిఖీ చేయబడతాయి.",
    "settings.scanPrefsSaved": "డౌన్‌లోడ్ స్కాన్ ప్రాధాన్యతలు సేవ్ చేయబడ్డాయి.",
    "settings.pref.documents": "పత్రాలు (PDF, Office, RTF)",
    "settings.pref.executables": "ఎగ్జిక్యూటబుల్స్ (EXE, DLL, MSI, SYS, SCR)",
    "settings.pref.scripts": "స్క్రిప్ట్‌లు (JS, VBS, BAT, CMD, PS1, PY, SH)",
    "settings.pref.archives": "ఆర్కైవ్‌లు (ZIP, RAR, 7Z, TAR, GZ)",
    "settings.pref.androidPackages": "ఆండ్రాయిడ్ ప్యాకేజీలు (APK)",
    "settings.pref.images": "చిత్రాలు (JPG, PNG, GIF, BMP, WEBP, TIFF, SVG)",
    "settings.pref.audio": "ఆడియో (MP3, WAV, AAC, FLAC, OGG, M4A, WMA)",
    "settings.pref.videos": "వీడియోలు (MP4, MKV, AVI, MOV, WEBM, WMV, MPEG)",
    "settings.pref.downloadNotifications": "ఒకే డౌన్‌లోడ్ నోటిఫికేషన్ చూపించు",
    "settings.pref.suspiciousWarnings": "అనుమానాస్పద డౌన్‌లోడ్ హెచ్చరికలు చూపించు",
    "nav.quarantine": "క్వారంటైన్",
    "quarantine.title": "క్వారంటైన్ & ఫైల్ నిర్వహణ",
    "quarantine.subtitle": "ఇక్కడకు తరలించబడిన అనుమానాస్పద ఫైళ్లు స్థానికంగా వేరు చేయబడతాయి మరియు అనుకోకుండా అమలు చేయబడవు.",
    "quarantine.refreshBtn": "రిఫ్రెష్",
    "quarantine.candidatesTitle": "క్వారంటైన్ కోసం గుర్తించబడిన డౌన్‌లోడ్‌లు",
    "quarantine.candidatesEmpty": "క్వారంటైన్ కోసం వేచి ఉన్న గుర్తించబడిన డౌన్‌లోడ్‌లు లేవు.",
    "quarantine.vaultTitle": "క్వారంటైన్ చేయబడిన ఫైళ్లు",
    "quarantine.emptyTitle": "క్వారంటైన్ చేసిన ఫైళ్లు లేవు",
    "quarantine.emptyText": "మీరు క్వారంటైన్ చేసిన ఫైళ్లు వాటి SHA-256 హ్యాష్, స్కాన్ ఫలితం మరియు పునరుద్ధరణ/తొలగింపు నియంత్రణలతో ఇక్కడ కనిపిస్తాయి.",
    "quarantine.labelCategory": "వర్గం",
    "quarantine.labelSize": "ఫైల్ పరిమాణం",
    "quarantine.labelSha": "SHA-256",
    "quarantine.labelDownloadDate": "డౌన్‌లోడ్ తేదీ",
    "quarantine.labelQuarantineDate": "క్వారంటైన్ తేదీ",
    "quarantine.quarantineBtn": "ఫైల్‌ను క్వారంటైన్ చేయండి",
    "quarantine.restoreBtn": "పునరుద్ధరించండి",
    "quarantine.deleteBtn": "శాశ్వతంగా తొలగించండి",
    "quarantine.confirmQuarantine": "ఈ ఫైల్‌ను సురక్షిత స్థానిక క్వారంటైన్‌లోకి తరలించాలా?",
    "quarantine.confirmRestore": "ఈ ఫైల్‌ను దాని అసలు ఫోల్డర్‌లోకి పునరుద్ధరించాలా?",
    "quarantine.confirmRestoreUnresolved": "హెచ్చరిక: ఈ ఫైల్‌లో పరిష్కరించని భద్రతా సంకేతాలు ఉన్నాయి. మీరు విశ్వసిస్తేనే దీన్ని పునరుద్ధరించండి.",
    "quarantine.confirmDelete": "హెచ్చరిక: శాశ్వత తొలగింపును రద్దు చేయలేము. ఈ క్వారంటైన్ ఫైల్‌ను తొలగించాలా?",
    "quarantine.quarantineSuccess": "ఫైల్ సురక్షిత క్వారంటైన్‌కు తరలించబడింది మరియు ధృవీకరించబడింది.",
    "quarantine.restoreSuccess": "ఫైల్ ధృవీకరించబడింది మరియు పునరుద్ధరించబడింది.",
    "quarantine.deleteSuccess": "క్వారంటైన్ ఫైల్ శాశ్వతంగా తొలగించబడింది.",
    "quarantine.actionError": "క్వారంటైన్ చర్య విఫలమైంది.",
    "quarantine.agentUnavailable": "స్థానిక DEFENDER ఏజెంట్ అందుబాటులో లేదు.",
    "settings.pref.clamavEnabled": "ఇన్‌స్టాల్ చేసినప్పుడు స్థానిక ClamAV యాంటీవైరస్‌ను ఉపయోగించండి",
    "settings.clamavStatusLabel": "స్థానిక ClamAV స్థితి:",
    "settings.clamavInstalled": "ఇన్‌స్టాల్ చేయబడింది",
    "settings.clamavNotInstalled": "ఇన్‌స్టాల్ చేయబడలేదు (ఐచ్ఛికం)",
    "settings.clamavAgentUnavailable": "స్థానిక ఏజెంట్ అందుబాటులో లేదు"
  }
};

/**
 * Translates a key into the requested language, falling back to English
 * and finally to the provided fallback or key itself.
 *
 * @param {string} lang
 * @param {string} key
 * @param {string} [fallback]
 * @returns {string}
 */
export function t(lang, key, fallback) {
  const safeLang = SUPPORTED_LANGUAGES.includes(lang) ? lang : DEFAULT_LANGUAGE;
  return (
    TRANSLATIONS[safeLang]?.[key] ??
    TRANSLATIONS[DEFAULT_LANGUAGE]?.[key] ??
    fallback ??
    key
  );
}

/**
 * Reads the saved display language from chrome.storage.local (defaults to "en").
 *
 * @param {object} [storageOverride]
 * @returns {Promise<string>}
 */
export async function getSavedLanguage(storageOverride) {
  const area = storageOverride || globalThis?.chrome?.storage?.local;
  if (!area || typeof area.get !== "function") {
    return DEFAULT_LANGUAGE;
  }

  try {
    const data = await new Promise((resolve) => {
      const maybePromise = area.get([LANGUAGE_STORAGE_KEY], (res) => resolve(res || {}));
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(resolve, () => resolve({}));
      }
    });
    const saved = data?.[LANGUAGE_STORAGE_KEY];
    return SUPPORTED_LANGUAGES.includes(saved) ? saved : DEFAULT_LANGUAGE;
  } catch {
    return DEFAULT_LANGUAGE;
  }
}

/**
 * Saves the selected display language to chrome.storage.local.
 *
 * @param {string} lang
 * @param {object} [storageOverride]
 * @returns {Promise<string>}
 */
export async function saveLanguage(lang, storageOverride) {
  const safeLang = SUPPORTED_LANGUAGES.includes(lang) ? lang : DEFAULT_LANGUAGE;
  const area = storageOverride || globalThis?.chrome?.storage?.local;
  if (!area || typeof area.set !== "function") {
    return safeLang;
  }

  try {
    await new Promise((resolve) => {
      const maybePromise = area.set({ [LANGUAGE_STORAGE_KEY]: safeLang }, resolve);
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(resolve, resolve);
      }
    });
  } catch {
    // Ignore storage write errors cleanly.
  }
  return safeLang;
}
