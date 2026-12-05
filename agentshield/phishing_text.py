"""User-facing wording for the phishing analyzer, in English and Hindi.

Every finding carries four strings: a full explanation (``en``/``hi``) and a
one-line "explain simply" version (``simple``/``simple_hi``). Strings may hold
``{placeholders}`` filled from the finding (brand, host, tld, ...). Keeping
the text here keeps ``phishing.py`` about detection, not copywriting.
"""
from __future__ import annotations

EXPLAIN: dict[str, dict[str, str]] = {
    # ------------------------------------------------------------ message
    "credential_request": {
        "en": "Legitimate banks and services do not need you to send a one-time code, password, PIN, or recovery code in a message.",
        "hi": "असली बैंक या सेवाएँ कभी मैसेज में OTP, पासवर्ड, PIN या रिकवरी कोड नहीं माँगतीं।",
        "simple": "It asks for your OTP, PIN or password. Never share these.",
        "simple_hi": "यह आपका OTP, PIN या पासवर्ड माँग रहा है। इन्हें कभी न बताएँ।",
    },
    "urgency": {
        "en": "The message pressures you to act before you can verify it independently.",
        "hi": "मैसेज आपको जाँच करने से पहले जल्दी कदम उठाने का दबाव बना रहा है।",
        "simple": "It rushes you. Scammers want you to act before you think.",
        "simple_hi": "यह जल्दबाज़ी करवा रहा है। ठग चाहते हैं कि आप सोचे बिना कदम उठाएँ।",
    },
    "threat_or_consequence": {
        "en": "A threat of account loss, legal trouble, or service suspension is being used to force a quick response.",
        "hi": "खाता बंद होने, कानूनी कार्रवाई या सेवा रुकने की धमकी देकर तुरंत जवाब के लिए डराया जा रहा है।",
        "simple": "It threatens you so that you panic.",
        "simple_hi": "यह आपको डराने के लिए धमकी दे रहा है।",
    },
    "financial_request": {
        "en": "The message asks for a payment, transfer, refund action, or money movement that should be verified out of band.",
        "hi": "मैसेज भुगतान, ट्रांसफर या रिफंड की कार्रवाई माँग रहा है; इसे किसी भरोसेमंद तरीके से अलग से जाँचें।",
        "simple": "It asks you to pay or move money.",
        "simple_hi": "यह आपसे पैसे भेजने या भुगतान करने को कह रहा है।",
    },
    "authority_impersonation": {
        "en": "The sender claims authority or a trusted organization without a way to verify that identity from the message itself.",
        "hi": "भेजने वाला बैंक, कंपनी या अधिकारी होने का दावा करता है, पर मैसेज से यह साबित नहीं होता।",
        "simple": "It pretends to be a bank, company or official.",
        "simple_hi": "यह बैंक, कंपनी या अधिकारी होने का दिखावा कर रहा है।",
    },
    "risky_attachment": {
        "en": "The message asks you to open or run an executable or active-content attachment.",
        "hi": "मैसेज ऐसी फ़ाइल खोलने या इंस्टॉल करने को कहता है जो फ़ोन या कंप्यूटर पर प्रोग्राम चला सकती है (जैसे APK/EXE)।",
        "simple": "It asks you to open or install a risky file.",
        "simple_hi": "यह खतरनाक फ़ाइल खोलने या इंस्टॉल करने को कह रहा है।",
    },
    "kyc_update": {
        "en": "It asks you to update or verify KYC, PAN or Aadhaar through a message. Banks and UIDAI do not complete KYC through SMS links or calls.",
        "hi": "यह मैसेज के ज़रिए KYC, PAN या आधार अपडेट/सत्यापित करने को कहता है। बैंक और UIDAI SMS लिंक या कॉल से KYC नहीं करवाते।",
        "simple": "Fake KYC update request. Update KYC only in the official app or at a branch.",
        "simple_hi": "नकली KYC अपडेट। KYC सिर्फ़ ऑफ़िशियल ऐप या ब्रांच में करें।",
    },
    "disconnection_threat": {
        "en": "It threatens to cut your electricity, SIM, FASTag or gas connection. Providers send official bills and notices; they do not ask you to call a personal mobile number.",
        "hi": "यह बिजली, SIM, FASTag या गैस कनेक्शन काटने की धमकी देता है। कंपनियाँ आधिकारिक बिल/नोटिस भेजती हैं, किसी निजी मोबाइल नंबर पर कॉल करने को नहीं कहतीं।",
        "simple": "Fake disconnection warning. Check your bill in the official app.",
        "simple_hi": "नकली कनेक्शन कटने की चेतावनी। बिल ऑफ़िशियल ऐप में देखें।",
    },
    "parcel_fee": {
        "en": "It claims a parcel is held or needs a fee or address update. Couriers and India Post do not collect fees through links in messages.",
        "hi": "यह कहता है कि पार्सल रुका है या फ़ीस/पता अपडेट चाहिए। कूरियर और इंडिया पोस्ट मैसेज के लिंक से फ़ीस नहीं लेते।",
        "simple": "Fake parcel problem. Track only on the courier's official site.",
        "simple_hi": "पार्सल की नकली समस्या। ट्रैकिंग सिर्फ़ ऑफ़िशियल साइट पर करें।",
    },
    "job_lure": {
        "en": "It offers easy work-from-home income or paid 'tasks', a common lure for task and investment scams.",
        "hi": "यह घर बैठे आसान कमाई या पैसे के बदले 'टास्क' का लालच देता है, जो टास्क/निवेश ठगी का आम तरीका है।",
        "simple": "A too-good-to-be-true job offer.",
        "simple_hi": "बहुत अच्छा लगने वाला नकली नौकरी का ऑफ़र।",
    },
    "upfront_fee": {
        "en": "It asks you to pay a registration, joining or processing fee first. Real employers and prize-givers do not charge you to receive money.",
        "hi": "यह पहले रजिस्ट्रेशन, जॉइनिंग या प्रोसेसिंग फ़ीस माँगता है। असली नौकरी या इनाम के लिए पैसे नहीं देने पड़ते।",
        "simple": "It asks for a fee first. Real jobs never charge you.",
        "simple_hi": "पहले फ़ीस माँग रहा है। असली नौकरी में पैसे नहीं लगते।",
    },
    "qr_to_receive": {
        "en": "It asks you to scan a QR code to receive money. Scanning a payment QR code only ever sends money; it never receives it.",
        "hi": "यह पैसे पाने के लिए QR कोड स्कैन करने को कहता है। पेमेंट QR स्कैन करने से पैसा कटता है, आता नहीं।",
        "simple": "Scanning a QR code sends money. You never scan to receive.",
        "simple_hi": "QR स्कैन करने से पैसे कटते हैं, आते नहीं।",
    },
    "upi_collect": {
        "en": "It asks you to approve a UPI request or enter your UPI PIN to receive money. Entering your PIN always sends money out.",
        "hi": "यह पैसे पाने के लिए UPI रिक्वेस्ट मंज़ूर करने या UPI PIN डालने को कहता है। PIN डालने से हमेशा पैसा जाता है।",
        "simple": "Entering your UPI PIN sends money. You never need it to receive.",
        "simple_hi": "UPI PIN डालने से पैसे जाते हैं। पैसे पाने के लिए PIN नहीं चाहिए।",
    },
    "digital_arrest": {
        "en": "It claims police, CBI, TRAI, customs or another agency is investigating you, often over a video call. Agencies do not arrest people or demand money over calls.",
        "hi": "यह दावा करता है कि पुलिस, CBI, TRAI, कस्टम या कोई एजेंसी आपकी जाँच कर रही है, अक्सर वीडियो कॉल पर। कोई एजेंसी कॉल पर गिरफ़्तारी या पैसे की माँग नहीं करती।",
        "simple": "A 'digital arrest' scam. Real police never arrest you on a video call.",
        "simple_hi": "'डिजिटल अरेस्ट' ठगी। असली पुलिस वीडियो कॉल पर गिरफ़्तार नहीं करती।",
    },
    "task_scam": {
        "en": "It pays you for simple online 'tasks' such as liking videos or rating hotels. These scams pay small amounts first, then ask you to deposit money to 'unlock' bigger earnings.",
        "hi": "यह वीडियो लाइक करने या होटल रेट करने जैसे आसान ऑनलाइन 'टास्क' के पैसे देने की बात करता है। ऐसी ठगी पहले थोड़े पैसे देती है, फिर बड़ी कमाई 'अनलॉक' करने के लिए पैसे जमा करवाती है।",
        "simple": "Paid 'tasks' like liking videos are a known scam.",
        "simple_hi": "वीडियो लाइक करने जैसे पैसे वाले 'टास्क' एक जानी-मानी ठगी है।",
    },
    "guaranteed_returns": {
        "en": "It promises guaranteed or unusually high investment returns. No genuine investment can guarantee profit.",
        "hi": "यह निवेश पर पक्का या असामान्य रूप से ऊँचा मुनाफ़ा देने का वादा करता है। कोई असली निवेश मुनाफ़े की गारंटी नहीं दे सकता।",
        "simple": "Guaranteed profit is a scam sign.",
        "simple_hi": "पक्के मुनाफ़े का वादा ठगी का संकेत है।",
    },
    "deceptive_domain_words": {
        "en": "The website name itself contains bait words ({words}) that scam sites use to look official.",
        "hi": "वेबसाइट के नाम में ही लालच वाले शब्द ({words}) हैं, जिनका इस्तेमाल ठगी वाली साइटें आधिकारिक दिखने के लिए करती हैं।",
        "simple": "The website name uses bait words like '{words}'.",
        "simple_hi": "वेबसाइट के नाम में '{words}' जैसे लालच वाले शब्द हैं।",
    },
    "brand_in_path": {
        "en": "The link mentions {brand} only in its path, while the site itself belongs to someone else.",
        "hi": "लिंक में {brand} का नाम सिर्फ़ पाथ में है, जबकि वेबसाइट किसी और की है।",
        "simple": "The {brand} name is in the link, but the site is not {brand}.",
        "simple_hi": "लिंक में {brand} का नाम है, पर साइट {brand} की नहीं है।",
    },
    "prize_lottery": {
        "en": "It says you won a prize, lottery or reward that you did not enter for.",
        "hi": "यह कहता है कि आपने कोई इनाम, लॉटरी या रिवॉर्ड जीता है जिसमें आपने हिस्सा ही नहीं लिया।",
        "simple": "You cannot win a lottery you never entered.",
        "simple_hi": "जिस लॉटरी में हिस्सा नहीं लिया, उसे जीत नहीं सकते।",
    },
    "gift_card_crypto": {
        "en": "It asks for payment in gift cards or cryptocurrency, which cannot be traced or reversed.",
        "hi": "यह गिफ़्ट कार्ड या क्रिप्टोकरेंसी में भुगतान माँगता है, जिसे ट्रेस या वापस नहीं किया जा सकता।",
        "simple": "Payment by gift card or crypto is a scam sign.",
        "simple_hi": "गिफ़्ट कार्ड या क्रिप्टो से भुगतान ठगी का संकेत है।",
    },
    "bank_detail_change": {
        "en": "It asks you to change a vendor's or payee's bank details, the core step in business email compromise (BEC) fraud.",
        "hi": "यह किसी वेंडर या भुगतान पाने वाले के बैंक विवरण बदलने को कहता है, जो बिज़नेस ईमेल धोखाधड़ी (BEC) का मुख्य कदम है।",
        "simple": "Changing bank details by message is a common business fraud. Call to confirm.",
        "simple_hi": "मैसेज से बैंक विवरण बदलवाना आम कारोबारी ठगी है। फ़ोन करके पुष्टि करें।",
    },
    "secrecy_request": {
        "en": "It asks you to keep the request secret or not tell anyone, which stops you from checking with others.",
        "hi": "यह बात छिपाने या किसी को न बताने को कहता है, ताकि आप किसी से पूछ न सकें।",
        "simple": "It tells you to keep it secret.",
        "simple_hi": "यह बात छिपाने को कह रहा है।",
    },
    "offplatform_contact": {
        "en": "It moves the conversation to Telegram, WhatsApp or a personal chat, away from official channels.",
        "hi": "यह बातचीत को Telegram, WhatsApp या निजी चैट पर ले जाता है, आधिकारिक चैनल से दूर।",
        "simple": "It moves you to Telegram or WhatsApp.",
        "simple_hi": "यह आपको Telegram या WhatsApp पर ले जा रहा है।",
    },
    "unknown_upi_id": {
        "en": "It asks you to pay a personal UPI ID ({upi}) rather than an organisation's verified account.",
        "hi": "यह किसी निजी UPI ID ({upi}) पर भुगतान करने को कहता है, किसी संस्था के सत्यापित खाते पर नहीं।",
        "simple": "It asks you to pay a personal UPI ID.",
        "simple_hi": "यह निजी UPI ID पर भुगतान माँग रहा है।",
    },
    "phone_callback": {
        "en": "It asks you to call or message a personal mobile number ({phone}). Organisations publish official helplines; look them up yourself.",
        "hi": "यह किसी निजी मोबाइल नंबर ({phone}) पर कॉल/मैसेज करने को कहता है। संस्थाओं के आधिकारिक हेल्पलाइन नंबर खुद खोजें।",
        "simple": "It asks you to call an unknown mobile number.",
        "simple_hi": "यह अनजान मोबाइल नंबर पर कॉल करने को कह रहा है।",
    },
    "spoofed_sender_domain": {
        "en": "The sender address uses a domain that imitates {brand}, but it is not an official {brand} domain.",
        "hi": "भेजने वाले का पता {brand} जैसा दिखने वाला डोमेन इस्तेमाल करता है, जो {brand} का आधिकारिक डोमेन नहीं है।",
        "simple": "A fake {brand} sender address.",
        "simple_hi": "{brand} का नकली ईमेल पता।",
    },
    "header_reply_mismatch": {
        "en": "The email's Reply-To or Return-Path ({other}) differs from the From domain ({sender}), so replies go to someone else.",
        "hi": "ईमेल का Reply-To या Return-Path ({other}) From डोमेन ({sender}) से अलग है, यानी जवाब किसी और के पास जाएगा।",
        "simple": "Replies go to a different address than the sender.",
        "simple_hi": "जवाब भेजने वाले से अलग किसी पते पर जाएगा।",
    },
    "header_auth_fail": {
        "en": "The pasted email headers show an SPF, DKIM or DMARC failure ({detail}), so the sender address may be forged.",
        "hi": "ईमेल हेडर में SPF, DKIM या DMARC फ़ेल है ({detail}), यानी भेजने वाले का पता नकली हो सकता है।",
        "simple": "The email failed sender checks; it may be forged.",
        "simple_hi": "ईमेल भेजने वाले की जाँच में फ़ेल है; यह नकली हो सकता है।",
    },
    # ---------------------------------------------------------------- URL
    "insecure_http": {
        "en": "This link uses HTTP, so the connection is not encrypted. HTTPS alone also does not prove a site is legitimate.",
        "hi": "यह लिंक HTTP का उपयोग करता है, यानी कनेक्शन एन्क्रिप्टेड नहीं है। HTTPS होना भी साइट के असली होने का सबूत नहीं है।",
        "simple": "The link is not secure (http).",
        "simple_hi": "लिंक सुरक्षित (https) नहीं है।",
    },
    "embedded_credentials": {
        "en": "The URL puts text and an '@' before the real hostname, a common way to disguise the real destination.",
        "hi": "URL असली होस्टनेम से पहले '@' के साथ टेक्स्ट डालता है, जिससे असली वेबसाइट छिप जाती है।",
        "simple": "The link hides its real address using '@'.",
        "simple_hi": "लिंक '@' से अपना असली पता छिपा रहा है।",
    },
    "unusual_port": {
        "en": "The URL uses the unusual web port {port}.",
        "hi": "URL असामान्य वेब पोर्ट {port} का उपयोग करता है।",
        "simple": "The link has an unusual format.",
        "simple_hi": "लिंक का रूप असामान्य है।",
    },
    "ip_literal": {
        "en": "The link points directly to an IP address instead of a recognizable domain.",
        "hi": "लिंक किसी पहचाने जाने वाले डोमेन के बजाय सीधे IP पते पर जाता है।",
        "simple": "The link is a number address, not a website name.",
        "simple_hi": "लिंक वेबसाइट का नाम नहीं, सीधा नंबर (IP) है।",
    },
    "shortened_url": {
        "en": "This is a URL-shortening service, so the destination is hidden until it is checked.",
        "hi": "यह छोटा (शॉर्ट) लिंक है, इसलिए असली मंज़िल छिपी है।",
        "simple": "A short link hides where it goes.",
        "simple_hi": "छोटा लिंक असली पता छिपाता है।",
    },
    "punycode_domain": {
        "en": "The hostname contains a punycode label that can represent lookalike Unicode characters.",
        "hi": "होस्टनेम में punycode है, जो मिलते-जुलते यूनिकोड अक्षर दिखा सकता है।",
        "simple": "The website name uses look-alike letters.",
        "simple_hi": "वेबसाइट के नाम में मिलते-जुलते अक्षर हैं।",
    },
    "lookalike_domain": {
        "en": "The hostname resembles {brand} but is not one of its official domains.",
        "hi": "होस्टनेम {brand} जैसा दिखता है, पर उसका आधिकारिक डोमेन नहीं है।",
        "simple": "A fake {brand} website.",
        "simple_hi": "नकली {brand} वेबसाइट।",
    },
    "homoglyph_domain": {
        "en": "The hostname swaps in look-alike letters from another alphabet to imitate {brand} ({skeleton}).",
        "hi": "होस्टनेम दूसरी लिपि के मिलते-जुलते अक्षर डालकर {brand} ({skeleton}) की नकल करता है।",
        "simple": "A fake {brand} website written with look-alike letters.",
        "simple_hi": "मिलते-जुलते अक्षरों से बनी नकली {brand} वेबसाइट।",
    },
    "many_subdomains": {
        "en": "The hostname has several subdomains, which can hide the part that controls the site.",
        "hi": "होस्टनेम में कई सबडोमेन हैं, जो असली नियंत्रण वाले हिस्से को छिपा सकते हैं।",
        "simple": "A confusing website name.",
        "simple_hi": "उलझा हुआ वेबसाइट नाम।",
    },
    "risky_download": {
        "en": "The link path ends in an executable or active-content file type.",
        "hi": "लिंक किसी प्रोग्राम/APK जैसी फ़ाइल पर खत्म होता है।",
        "simple": "The link downloads a risky file.",
        "simple_hi": "लिंक खतरनाक फ़ाइल डाउनलोड करता है।",
    },
    "suspicious_tld": {
        "en": "The domain ends in {tld}, a low-cost ending that is heavily used for short-lived scam sites. That alone does not prove abuse.",
        "hi": "डोमेन {tld} पर खत्म होता है, जो सस्ता है और अक्सर अस्थायी ठगी वाली साइटों में इस्तेमाल होता है। सिर्फ़ इससे ठगी साबित नहीं होती।",
        "simple": "An unusual website ending ({tld}).",
        "simple_hi": "असामान्य वेबसाइट एंडिंग ({tld})।",
    },
    "family_new_number": {
        "en": "It claims to be your child or parent writing from a new or borrowed phone. Scammers use this story so you cannot check by calling the old number.",
        "hi": "यह आपका बच्चा या माता-पिता होने का दावा करता है जो नए या उधार के फ़ोन से लिख रहा है। ठग यह कहानी इसलिए बनाते हैं ताकि आप पुराने नंबर पर कॉल करके जाँच न कर सकें।",
        "simple": "\"New number\" from family? Call their old number first.",
        "simple_hi": "परिवार का \"नया नंबर\"? पहले पुराने नंबर पर कॉल करें।",
    },
    "crypto_doubling": {
        "en": "It promises to send back more crypto than you send (a 'giveaway' or 'airdrop'). Crypto sent to a stranger's wallet never comes back.",
        "hi": "यह वादा करता है कि आप जितना क्रिप्टो भेजेंगे उससे ज़्यादा वापस मिलेगा ('गिववे' या 'एयरड्रॉप')। किसी अनजान वॉलेट में भेजा क्रिप्टो कभी वापस नहीं आता।",
        "simple": "Send crypto, get double back? It is always a scam.",
        "simple_hi": "क्रिप्टो भेजो, दोगुना पाओ? यह हमेशा धोखा होता है।",
    },
    "investment_group": {
        "en": "It invites you to a VIP or private stock-tips / trading group or promises 'sure-shot' calls. SEBI-registered advisers do not sell guaranteed tips in chat groups.",
        "hi": "यह आपको VIP या प्राइवेट स्टॉक-टिप्स / ट्रेडिंग ग्रुप में बुलाता है या 'पक्के' टिप्स का वादा करता है। SEBI-पंजीकृत सलाहकार चैट ग्रुप में गारंटी वाले टिप्स नहीं बेचते।",
        "simple": "A \"VIP\" trading tips group. These usually take your money and vanish.",
        "simple_hi": "\"VIP\" ट्रेडिंग टिप्स ग्रुप। ये अक्सर पैसा लेकर गायब हो जाते हैं।",
    },
    "customs_release_fee": {
        "en": "It says a gift or parcel is held at customs or the airport until you pay a fee. Customs never asks you to pay into a person's account, and online 'friends' who send gifts are a known scam.",
        "hi": "यह कहता है कि गिफ्ट या पार्सल कस्टम या एयरपोर्ट पर रुका है और फ़ीस भरने पर ही मिलेगा। कस्टम कभी किसी व्यक्ति के खाते में पैसे नहीं मँगवाता, और गिफ्ट भेजने वाले ऑनलाइन 'दोस्त' एक जाना-माना धोखा हैं।",
        "simple": "A \"gift stuck at customs\" fee. Do not pay.",
        "simple_hi": "\"कस्टम में रुका गिफ्ट\" वाली फ़ीस। भुगतान न करें।",
    },
    "known_phishing_url": {
        "en": "This link is on the public {feed} list of known phishing or malware links (snapshot from {date}). Do not open it.",
        "hi": "यह लिंक ज्ञात फ़िशिंग या मैलवेयर लिंक की सार्वजनिक {feed} सूची में है ({date} की सूची)। इसे न खोलें।",
        "simple": "This link is already reported as a scam. Do not open it.",
        "simple_hi": "यह लिंक पहले से धोखाधड़ी के रूप में दर्ज है। इसे न खोलें।",
    },
    "tunnel_host": {
        "en": "The link goes through a tunnel or dynamic-DNS service ({host}) that points at someone's own computer. Real banks and companies never send these links.",
        "hi": "यह लिंक एक टनल या डायनेमिक-DNS सेवा ({host}) से होकर किसी के अपने कंप्यूटर तक जाता है। असली बैंक या कंपनियाँ ऐसे लिंक कभी नहीं भेजतीं।",
        "simple": "A temporary link to someone's own computer. Do not open it.",
        "simple_hi": "किसी के अपने कंप्यूटर का अस्थायी लिंक। इसे न खोलें।",
    },
    "random_subdomain": {
        "en": "The site name ({label}) looks machine-generated and sits on free hosting, next to a login page or a brand name. Phishing kits create names like this in bulk.",
        "hi": "साइट का नाम ({label}) मशीन से बना लगता है और मुफ़्त होस्टिंग पर है, साथ में लॉगिन पेज या ब्रांड का नाम है। फ़िशिंग किट ऐसे नाम थोक में बनाती हैं।",
        "simple": "A random-looking site name on free hosting. Likely a fake page.",
        "simple_hi": "मुफ़्त होस्टिंग पर बेतरतीब नाम वाली साइट। शायद नकली पेज।",
    },
    "free_hosting": {
        "en": "The site is hosted on a free website builder ({host}) where anyone can publish a page in minutes.",
        "hi": "साइट एक मुफ़्त वेबसाइट बिल्डर ({host}) पर है, जहाँ कोई भी मिनटों में पेज बना सकता है।",
        "simple": "A free website that anyone can make.",
        "simple_hi": "मुफ़्त वेबसाइट, जिसे कोई भी बना सकता है।",
    },
    "free_hosting_brand": {
        "en": "A {brand} page on a free hosting service ({host}). {brand} does not host its sign-in pages there.",
        "hi": "मुफ़्त होस्टिंग ({host}) पर {brand} का पेज। {brand} अपने लॉगिन पेज वहाँ नहीं रखता।",
        "simple": "A fake {brand} page on a free website.",
        "simple_hi": "मुफ़्त वेबसाइट पर नकली {brand} पेज।",
    },
    "credential_path": {
        "en": "The link path looks like a sign-in or verification page ({path}) on a domain that is not the official one.",
        "hi": "लिंक का पाथ लॉगिन या सत्यापन पेज ({path}) जैसा है, पर डोमेन आधिकारिक नहीं है।",
        "simple": "The link opens a login page on an unofficial site.",
        "simple_hi": "लिंक अनौपचारिक साइट पर लॉगिन पेज खोलता है।",
    },
    "display_domain_mismatch": {
        "en": "The message presents {brand} as the destination, but the link goes to {host}.",
        "hi": "मैसेज {brand} का नाम लेता है, पर लिंक {host} पर जाता है।",
        "simple": "It says {brand}, but the link goes somewhere else.",
        "simple_hi": "नाम {brand} का है, पर लिंक कहीं और जाता है।",
    },
    "redirect_chain": {
        "en": "This URL passed through {n} redirect(s) before reaching its final destination.",
        "hi": "यह URL अपनी अंतिम मंज़िल तक पहुँचने से पहले {n} रीडायरेक्ट से गुज़रा।",
        "simple": "The link bounces through other sites.",
        "simple_hi": "लिंक दूसरी साइटों से होकर जाता है।",
    },
    "cross_domain_redirect": {
        "en": "The redirect changes from {first} to a different registered domain, {final}.",
        "hi": "रीडायरेक्ट {first} से किसी दूसरे डोमेन {final} पर ले जाता है।",
        "simple": "The link ends up on a different website.",
        "simple_hi": "लिंक किसी दूसरी वेबसाइट पर पहुँचता है।",
    },
    "https_downgrade": {
        "en": "The redirect downgrades the link from HTTPS to unencrypted HTTP.",
        "hi": "रीडायरेक्ट लिंक को HTTPS से असुरक्षित HTTP पर ले जाता है।",
        "simple": "The link drops to an insecure connection.",
        "simple_hi": "लिंक असुरक्षित कनेक्शन पर चला जाता है।",
    },
    "redirected_lookalike_domain": {
        "en": "The redirect ends at a hostname that imitates {brand}.",
        "hi": "रीडायरेक्ट {brand} जैसे दिखने वाले नकली डोमेन पर खत्म होता है।",
        "simple": "The link ends on a fake {brand} site.",
        "simple_hi": "लिंक नकली {brand} साइट पर पहुँचता है।",
    },
    "new_domain": {
        "en": "The domain was registered {days} day(s) ago according to its public RDAP record. Scam sites are often only days old.",
        "hi": "सार्वजनिक RDAP रिकॉर्ड के अनुसार यह डोमेन {days} दिन पहले रजिस्टर हुआ। ठगी की साइटें अक्सर कुछ ही दिन पुरानी होती हैं।",
        "simple": "The website is brand new ({days} days old).",
        "simple_hi": "वेबसाइट बिल्कुल नई है ({days} दिन पुरानी)।",
    },
}


#: One-sentence "what this scam is trying to do", per scam type.
SCAM_SUMMARIES: dict[str, dict[str, str]] = {
    "kyc_update": {
        "en": "This looks like a fake KYC or account-update message trying to get you to enter your bank login or OTP on a fake page.",
        "hi": "यह नकली KYC या खाता-अपडेट मैसेज लगता है, जो आपसे नकली पेज पर बैंक लॉगिन या OTP डलवाना चाहता है।",
    },
    "upi_refund": {
        "en": "This looks like a fake refund or UPI request trying to make you approve a payment or share your UPI PIN or OTP.",
        "hi": "यह नकली रिफंड या UPI रिक्वेस्ट लगती है, जो आपसे भुगतान मंज़ूर करवाना या UPI PIN/OTP लेना चाहती है।",
    },
    "parcel_fee": {
        "en": "This looks like a fake delivery message trying to collect a small 'fee' along with your card or bank details.",
        "hi": "यह नकली डिलीवरी मैसेज लगता है, जो छोटी 'फ़ीस' के बहाने आपके कार्ड या बैंक विवरण लेना चाहता है।",
    },
    "utility_disconnect": {
        "en": "This looks like a fake disconnection warning trying to scare you into calling a scammer, paying, or installing a remote-access app.",
        "hi": "यह नकली कनेक्शन-कटने की चेतावनी लगती है, जो डराकर आपसे ठग को कॉल, भुगतान या रिमोट-एक्सेस ऐप इंस्टॉल करवाना चाहती है।",
    },
    "family_impersonation": {
        "en": "This looks like someone pretending to be your child or parent on a 'new number' so they can ask you for money.",
        "hi": "यह कोई 'नए नंबर' से आपका बच्चा या माता-पिता बनकर पैसे माँगने की कोशिश लगती है।",
    },
    "crypto_giveaway": {
        "en": "This looks like a fake crypto giveaway: you send coins and nothing comes back.",
        "hi": "यह नकली क्रिप्टो गिववे लगता है: आप कॉइन भेजेंगे और कुछ वापस नहीं आएगा।",
    },
    "investment_tip": {
        "en": "This looks like a fake investment or stock-tips scheme promising returns no real investment can guarantee.",
        "hi": "यह नकली निवेश या स्टॉक-टिप्स योजना लगती है, जो ऐसे मुनाफ़े का वादा करती है जिसकी कोई असली निवेश गारंटी नहीं दे सकता।",
    },
    "romance_customs": {
        "en": "This looks like a 'gift stuck at customs' scam, often run by an online friend or a fake customs officer, to collect release fees.",
        "hi": "यह 'कस्टम में रुका गिफ्ट' वाला धोखा लगता है, जो अक्सर कोई ऑनलाइन दोस्त या नकली कस्टम अधिकारी फ़ीस वसूलने के लिए करता है।",
    },
    "job_task": {
        "en": "This looks like a fake job or 'task' offer that will ask you to pay fees or deposit money before you are ever paid.",
        "hi": "यह नकली नौकरी या 'टास्क' ऑफ़र लगता है, जो कमाई से पहले आपसे फ़ीस या पैसे जमा करवाएगा।",
    },
    "bec_payment": {
        "en": "This looks like business email fraud trying to redirect a payment to the scammer's bank account.",
        "hi": "यह कारोबारी ईमेल धोखाधड़ी लगती है, जो किसी भुगतान को ठग के बैंक खाते में भिजवाना चाहती है।",
    },
    "qr_refund": {
        "en": "This looks like a QR-code scam: scanning the code would send money from your account, not bring money in.",
        "hi": "यह QR-कोड ठगी लगती है: कोड स्कैन करने से आपके खाते से पैसा जाएगा, आएगा नहीं।",
    },
    "prize_lottery": {
        "en": "This looks like a fake prize or lottery message trying to collect a 'processing fee' or your personal details.",
        "hi": "यह नकली इनाम या लॉटरी मैसेज लगता है, जो 'प्रोसेसिंग फ़ीस' या आपकी निजी जानकारी लेना चाहता है।",
    },
    "digital_arrest": {
        "en": "This looks like a 'digital arrest' scam: fake officials threaten arrest to pressure you into transferring money.",
        "hi": "यह 'डिजिटल अरेस्ट' ठगी लगती है: नकली अधिकारी गिरफ़्तारी की धमकी देकर पैसे ट्रांसफर करवाना चाहते हैं।",
    },
    "credential_harvest": {
        "en": "This looks like phishing that tries to steal your password, OTP or login through a fake website or a reply.",
        "hi": "यह फ़िशिंग लगती है, जो नकली वेबसाइट या जवाब के ज़रिए आपका पासवर्ड, OTP या लॉगिन चुराना चाहती है।",
    },
    "generic": {
        "en": "This message shows several warning signs of a scam; verify it through an official channel before you act.",
        "hi": "इस मैसेज में ठगी के कई संकेत हैं; कोई कदम उठाने से पहले आधिकारिक माध्यम से जाँच करें।",
    },
    "none": {
        "en": "No known phishing indicators were detected. This does not guarantee the message is safe.",
        "hi": "कोई जाना-पहचाना फ़िशिंग संकेत नहीं मिला। इसका मतलब यह नहीं कि मैसेज पक्का सुरक्षित है।",
    },
}


#: Scam-type specific advice, shown before the general steps.
SCAM_STEPS: dict[str, dict[str, str]] = {
    "kyc_update": {
        "title": "Update KYC only through official channels",
        "detail": "Banks and UIDAI never complete KYC through an SMS link. Use your bank's official app or visit a branch.",
        "title_hi": "KYC सिर्फ़ आधिकारिक तरीके से अपडेट करें",
        "detail_hi": "बैंक और UIDAI कभी SMS लिंक से KYC नहीं करवाते। बैंक के ऑफ़िशियल ऐप या ब्रांच का ही उपयोग करें।",
    },
    "upi_refund": {
        "title": "You never need a PIN to receive money",
        "detail": "Receiving money never needs your UPI PIN, an OTP or approving a request. Decline unknown requests in your UPI app.",
        "title_hi": "पैसे पाने के लिए PIN नहीं चाहिए",
        "detail_hi": "पैसे पाने के लिए कभी UPI PIN, OTP या रिक्वेस्ट मंज़ूर करने की ज़रूरत नहीं होती। अनजान रिक्वेस्ट UPI ऐप में अस्वीकार करें।",
    },
    "parcel_fee": {
        "title": "Track parcels on the official site",
        "detail": "Type the courier's official website yourself (for India Post: indiapost.gov.in) and enter your tracking number there.",
        "title_hi": "पार्सल ऑफ़िशियल साइट पर ट्रैक करें",
        "detail_hi": "कूरियर की आधिकारिक वेबसाइट खुद टाइप करें (इंडिया पोस्ट: indiapost.gov.in) और वहीं ट्रैकिंग नंबर डालें।",
    },
    "utility_disconnect": {
        "title": "Check with your provider directly",
        "detail": "Look up your bill in the provider's official app or website and call the helpline printed on your bill, not a number from the message. Do not install apps they suggest.",
        "title_hi": "सीधे अपनी कंपनी से जाँचें",
        "detail_hi": "बिल कंपनी के ऑफ़िशियल ऐप/वेबसाइट पर देखें और बिल पर छपे हेल्पलाइन नंबर पर कॉल करें, मैसेज वाले नंबर पर नहीं। उनके बताए ऐप इंस्टॉल न करें।",
    },
    "family_impersonation": {
        "title": "Call the old number before sending anything",
        "detail": "Call your family member on the number you already have, or ask a question only they would know. Do not send money to a new number or a 'friend's account'.",
        "title_hi": "कुछ भेजने से पहले पुराने नंबर पर कॉल करें",
        "detail_hi": "परिवार के सदस्य को उस नंबर पर कॉल करें जो आपके पास पहले से है, या ऐसा सवाल पूछें जो सिर्फ़ वही जानते हों। नए नंबर या 'दोस्त के खाते' में पैसे न भेजें।",
    },
    "crypto_giveaway": {
        "title": "Never send crypto to get more back",
        "detail": "No exchange, company or celebrity doubles crypto you send. Transfers cannot be reversed. Ignore the offer and report the account.",
        "title_hi": "ज़्यादा पाने के लिए कभी क्रिप्टो न भेजें",
        "detail_hi": "कोई एक्सचेंज, कंपनी या सेलिब्रिटी भेजा गया क्रिप्टो दोगुना नहीं करता। ट्रांसफर वापस नहीं होते। ऑफ़र को अनदेखा करें और अकाउंट रिपोर्ट करें।",
    },
    "investment_tip": {
        "title": "Invest only through registered channels",
        "detail": "Check any adviser on the SEBI website before paying. Do not deposit money into apps or accounts shared in WhatsApp or Telegram groups.",
        "title_hi": "सिर्फ़ पंजीकृत माध्यम से निवेश करें",
        "detail_hi": "भुगतान से पहले सलाहकार को SEBI की वेबसाइट पर जाँचें। WhatsApp या Telegram ग्रुप में दिए ऐप या खातों में पैसे जमा न करें।",
    },
    "romance_customs": {
        "title": "Customs never collects fees by message",
        "detail": "Do not pay any 'customs', 'clearance' or 'release' fee asked for by message or by an online friend. Real duty is paid on the courier's official site or at the counter.",
        "title_hi": "कस्टम कभी मैसेज से फ़ीस नहीं लेता",
        "detail_hi": "मैसेज या ऑनलाइन दोस्त के कहने पर कोई 'कस्टम', 'क्लीयरेंस' या 'रिलीज़' फ़ीस न भरें। असली ड्यूटी कूरियर की ऑफ़िशियल साइट या काउंटर पर भरी जाती है।",
    },
    "job_task": {
        "title": "Never pay to get a job",
        "detail": "Genuine employers do not charge registration fees or ask you to deposit money for tasks. Stop replying and block the contact.",
        "title_hi": "नौकरी पाने के लिए कभी पैसे न दें",
        "detail_hi": "असली नियोक्ता रजिस्ट्रेशन फ़ीस नहीं लेते और न ही टास्क के लिए पैसे जमा करवाते हैं। जवाब देना बंद करें और नंबर ब्लॉक करें।",
    },
    "bec_payment": {
        "title": "Call to confirm bank-detail changes",
        "detail": "Before paying or changing any vendor's bank details, call the vendor or colleague on a number you already have, not one in the email.",
        "title_hi": "बैंक विवरण बदलने की पुष्टि फ़ोन पर करें",
        "detail_hi": "भुगतान करने या वेंडर का बैंक विवरण बदलने से पहले उस व्यक्ति को पहले से मौजूद नंबर पर फ़ोन करें, ईमेल वाले नंबर पर नहीं।",
    },
    "qr_refund": {
        "title": "Never scan a QR code to receive money",
        "detail": "A payment QR code is only for paying. If someone says scanning will send you money, it is a scam.",
        "title_hi": "पैसे पाने के लिए QR कभी स्कैन न करें",
        "detail_hi": "पेमेंट QR कोड सिर्फ़ भुगतान के लिए होता है। अगर कोई कहे कि स्कैन करने से पैसे मिलेंगे, तो यह ठगी है।",
    },
    "prize_lottery": {
        "title": "Ignore prizes you never entered",
        "detail": "Do not pay any 'tax' or 'processing fee' to claim a prize, and do not send personal documents.",
        "title_hi": "जिस इनाम में हिस्सा नहीं लिया, उसे नज़रअंदाज़ करें",
        "detail_hi": "इनाम पाने के लिए कोई 'टैक्स' या 'प्रोसेसिंग फ़ीस' न दें और निजी दस्तावेज़ न भेजें।",
    },
    "digital_arrest": {
        "title": "Hang up: there is no 'digital arrest'",
        "detail": "Police, CBI or customs never arrest people or demand money over video calls. Disconnect and call the national cyber helpline 1930.",
        "title_hi": "कॉल काटें: 'डिजिटल अरेस्ट' जैसा कुछ नहीं होता",
        "detail_hi": "पुलिस, CBI या कस्टम कभी वीडियो कॉल पर गिरफ़्तारी या पैसे की माँग नहीं करते। कॉल काटें और राष्ट्रीय साइबर हेल्पलाइन 1930 पर कॉल करें।",
    },
    "credential_harvest": {
        "title": "Sign in only by typing the address yourself",
        "detail": "Open the official app or type the website address yourself; never sign in through a link in a message.",
        "title_hi": "सिर्फ़ खुद पता टाइप करके लॉगिन करें",
        "detail_hi": "ऑफ़िशियल ऐप खोलें या वेबसाइट का पता खुद टाइप करें; मैसेज के लिंक से कभी लॉगिन न करें।",
    },
}

#: General steps, always in this order (the payment step only when relevant).
STEP_PAUSE = {
    "title": "Pause before interacting",
    "detail": "Do not click links, open attachments, reply, or call numbers from the message.",
    "title_hi": "रुकें, जल्दबाज़ी न करें",
    "detail_hi": "मैसेज के लिंक या अटैचमेंट न खोलें, जवाब न दें और उसमें दिए नंबर पर कॉल न करें।",
}
STEP_CODES = {
    "title": "Keep codes private",
    "detail": "Never share an OTP, password, PIN, or recovery code with a sender or caller.",
    "title_hi": "कोड किसी को न बताएँ",
    "detail_hi": "OTP, पासवर्ड, PIN या रिकवरी कोड कभी किसी भेजने वाले या कॉल करने वाले को न बताएँ।",
}
STEP_VERIFY = {
    "title": "Verify independently",
    "detail": "Open the official app or type the known website address yourself, then contact support using its published details.",
    "title_hi": "खुद जाँचें",
    "detail_hi": "ऑफ़िशियल ऐप खोलें या जानी-पहचानी वेबसाइट खुद टाइप करें, फिर उनके प्रकाशित नंबर पर संपर्क करें।",
}
STEP_PAYMENT = {
    "title": "Confirm payment requests",
    "detail": "Check with the person or organization using a contact method you already trust before sending money.",
    "title_hi": "भुगतान की पुष्टि करें",
    "detail_hi": "पैसे भेजने से पहले उस व्यक्ति या संस्था से किसी पहले से भरोसेमंद तरीके से पुष्टि करें।",
}
STEP_REPORT = {
    "title": "Report the message",
    "detail": "Report the suspicious SMS, call or WhatsApp message on Sanchar Saathi's Chakshu facility (sancharsaathi.gov.in), then block the sender.",
    "title_hi": "मैसेज की शिकायत करें",
    "detail_hi": "संदिग्ध SMS, कॉल या WhatsApp मैसेज की शिकायत संचार साथी के 'चक्षु' (sancharsaathi.gov.in) पर करें, फिर भेजने वाले को ब्लॉक करें।",
}
STEP_ALREADY_ACTED = {
    "title": "If you already acted",
    "detail": "Call your bank on its official number to block cards or UPI, call the national cyber helpline 1930 or report at cybercrime.gov.in, and change affected passwords.",
    "title_hi": "अगर आपने पहले ही कदम उठा लिया है",
    "detail_hi": "कार्ड/UPI ब्लॉक करवाने के लिए बैंक के आधिकारिक नंबर पर कॉल करें, राष्ट्रीय साइबर हेल्पलाइन 1930 पर कॉल करें या cybercrime.gov.in पर शिकायत करें, और प्रभावित पासवर्ड बदलें।",
}

HEADLINES = {
    "critical": ("Critical phishing risk", "गंभीर फ़िशिंग खतरा"),
    "high": ("High phishing risk", "फ़िशिंग का अधिक खतरा"),
    "medium": ("Suspicious indicators found", "संदिग्ध संकेत मिले"),
    "low": ("No strong phishing indicators found", "फ़िशिंग के कोई मज़बूत संकेत नहीं मिले"),
}

METHOD_NOTE = (
    "Rule-based triage helps prioritize review; it cannot verify a sender's identity "
    "or prove that a message is safe."
)
METHOD_NOTE_HI = (
    "नियम-आधारित जाँच प्राथमिकता तय करने में मदद करती है; यह भेजने वाले की पहचान "
    "सत्यापित नहीं कर सकती और न ही साबित कर सकती है कि मैसेज सुरक्षित है।"
)


def explain(key: str, **values: object) -> dict[str, str]:
    """Return the four strings for ``key`` with placeholders filled."""
    table = EXPLAIN[key]
    out: dict[str, str] = {}
    for field in ("en", "hi", "simple", "simple_hi"):
        text = table[field]
        try:
            text = text.format(**values)
        except (KeyError, IndexError):
            pass
        out[field] = text
    return out
