"""Build agentshield/data/eval/phishing_eval.jsonl from the hand-written samples.

Every sample below was written for this project (no third-party text), so the
file can be committed. Scam domains are plausible-looking but fictitious;
legitimate samples use real official domains. Splits are assigned
deterministically, stratified by (label, scam_type): alternate items go to
"train" and "heldout", so each scam type appears in both halves. Once a
sample has a split it keeps it on every rebuild (see _existing_splits).

Run:  python scripts/build_phishing_eval.py
"""
from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "agentshield" / "data" / "eval" / "phishing_eval.jsonl"

# (scam_type, language, input_type, text)
PHISHING: list[tuple[str, str, str, str]] = [
    # ---- kyc_update
    ("kyc_update", "en", "message", "Dear SBI customer, your KYC has expired and your YONO account will be blocked within 24 hours. Update now: https://sbi-kyc-verify.in/update"),
    ("kyc_update", "en", "message", "HDFC Bank: Your PAN is not linked. NetBanking will be deactivated today. Link PAN here http://hdfc-pan-link.co/login"),
    ("kyc_update", "en", "message", "ICICI: Re-KYC pending for A/c XX4821. Complete within 2 hours to avoid suspension: icici-rekyc-update.com"),
    ("kyc_update", "en", "message", "Your Paytm KYC is incomplete. Wallet will be blocked. Call our KYC executive on 7865409213 to verify."),
    ("kyc_update", "en", "message", "Dear user your Aadhaar is suspended due to KYC mismatch. Update immediately at https://uidai-aadhaar-update.online/verify"),
    ("kyc_update", "hi", "message", "प्रिय ग्राहक, आपका KYC अपडेट नहीं है, आज रात आपका खाता बंद हो जाएगा। तुरंत अपडेट करें: http://sbi-kyc-online.in"),
    ("kyc_update", "hi", "message", "आपका पैन कार्ड बैंक खाते से लिंक नहीं है। खाता ब्लॉक होने से बचाने के लिए यहाँ लिंक करें https://pan-link-sbi.top/kyc"),
    ("kyc_update", "hinglish", "message", "Dear customer aapka KYC expire ho gaya hai, account band ho jayega. Abhi update karein: https://kyc-update-bank.xyz"),
    ("kyc_update", "hinglish", "message", "SBI: aapka YONO account block ho jayega, KYC update karo jaldi is link pe http://yono-sbi-kyc.in/login"),
    ("kyc_update", "kn", "message", "ನಿಮ್ಮ KYC ಅವಧಿ ಮುಗಿದಿದೆ. ತಕ್ಷಣ update ಮಾಡಿ ಇಲ್ಲದಿದ್ದರೆ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ: https://canara-kyc-update.com"),
    ("kyc_update", "en", "message", "Kotak: Your account is restricted due to pending e-KYC. Verify your details using the link kotak-ekyc-verify.com/secure"),
    ("kyc_update", "en", "message", "Final reminder: Update your Aadhaar-PAN KYC before midnight or your bank account will be frozen. Share the OTP you receive with our agent to complete."),
    ("kyc_update", "en", "message", "Dear Customer, your SIM KYC is pending as per TRAI. Your number will be blocked in 24 hrs. Call 9123456780 to complete KYC."),
    ("kyc_update", "hi", "message", "आधार KYC सत्यापन लंबित है। अपना OTP बताएं वरना सेवा बंद हो जाएगी।"),
    # ---- upi_refund
    ("upi_refund", "en", "message", "Your refund of Rs 4,999 is pending. Approve the UPI request to receive the amount in your account."),
    ("upi_refund", "en", "message", "Electricity board refund Rs 1,250 approved. Enter your UPI PIN on the request to get the refund credited."),
    ("upi_refund", "en", "message", "Hi, I sent you Rs 5000 by mistake on PhonePe. Please refund it to my UPI rahul.kumar88@ybl, urgent hospital need."),
    ("upi_refund", "hi", "message", "आपका UPI रिफंड ₹2,999 रुका हुआ है। रिफंड पाने के लिए PIN डालें और रिक्वेस्ट मंज़ूर करें।"),
    ("upi_refund", "hinglish", "message", "Sir aapka refund 1500 rs aa raha hai, bas request accept karke UPI PIN daal dijiye, paise turant aa jayenge."),
    ("upi_refund", "en", "message", "Flipkart: Your order refund of Rs 2,349 failed. Click http://flipkart-refund-claim.in to claim refund to your bank account."),
    ("upi_refund", "en", "message", "Income Tax refund of Rs 15,490 has been approved. Submit your account details to receive it: https://incometax-refund-gov.in/claim"),
    ("upi_refund", "hinglish", "message", "Aapka cashback 799 rs pending hai. Paytm refund ke liye link kholo aur OTP share karo: paytm-cashback-offer.xyz"),
    ("upi_refund", "en", "message", "Your Amazon refund of Rs 1,199 is on hold. To process, accept the collect request we sent and enter your PIN to receive money."),
    ("upi_refund", "hi", "message", "गलती से आपके खाते में ₹10,000 चले गए हैं। कृपया तुरंत 9876501234@paytm पर रुपये वापस भेजें।"),
    ("upi_refund", "en", "message", "GPay cashback Rs 850 credited to your wallet! Enter UPI PIN in the app request to claim cashback before it expires today."),
    ("upi_refund", "kn", "message", "ನಿಮ್ಮ ₹3000 ಮರುಪಾವತಿ ಬಾಕಿ ಇದೆ. ಹಣ ಪಡೆಯಲು ನಿಮ್ಮ OTP ಕಳುಹಿಸಿ."),
    # ---- parcel_fee
    ("parcel_fee", "en", "message", "India Post: Your parcel could not be delivered due to incomplete address. Update within 12 hours: https://indiapost-track.top/redeliver"),
    ("parcel_fee", "en", "message", "Your package is on hold at our warehouse. Pay a small fee of Rs 25 to reschedule delivery: http://in-post-delivery.click/pay"),
    ("parcel_fee", "en", "message", "Customs: an international parcel in your name is held. Pay customs duty Rs 2,450 to release the consignment via bit.ly/cust-pay"),
    ("parcel_fee", "en", "message", "DTDC: Shipment AWB 7781234 failed delivery. Confirm address and pay Rs 19 redelivery charges at dtdc-redeliver.live"),
    ("parcel_fee", "hi", "message", "इंडिया पोस्ट: आपका पार्सल अधूरा पता होने के कारण रुका है। पता अपडेट करें: https://indiapost-address.shop/in"),
    ("parcel_fee", "hinglish", "message", "Aapka courier hold pe hai, address incomplete hai. 24 ghante mein update karo warna parcel return ho jayega: http://bluedart-update.xyz"),
    ("parcel_fee", "en", "message", "FedEx: A package containing your documents was seized by customs. Call officer at 8899001122 to avoid legal action."),
    ("parcel_fee", "en", "message", "Speed Post: delivery attempt failed. Please pay the pending fee of Rs 30 to re-deliver: https://speedpost-pay.vip"),
    ("parcel_fee", "en", "message", "Your Amazon package is held due to unpaid shipping fee. Update your card details at amazon-shipping-fee.com"),
    ("parcel_fee", "kn", "message", "ನಿಮ್ಮ parcel ವಿಳಾಸ ಅಪೂರ್ಣದ ಕಾರಣ held ಆಗಿದೆ. ತಕ್ಷಣ ಇಲ್ಲಿ update ಮಾಡಿ: https://indiapost-kn.top/update"),
    ("parcel_fee", "hi", "message", "आपका कूरियर कस्टम पर रोका गया है। रिलीज़ के लिए ₹1,500 शुल्क तुरंत इस UPI पर भेजें: customs.release@okaxis"),
    ("parcel_fee", "en", "message", "Delhivery: your order could not be delivered. Reply with your OTP to the delivery agent to confirm redelivery."),
    # ---- utility_disconnect
    ("utility_disconnect", "en", "message", "Dear Consumer, your electricity power will be disconnected tonight at 9.30 PM because your previous month bill was not updated. Please immediately contact our electricity officer 7439871230."),
    ("utility_disconnect", "en", "message", "BESCOM: Your power connection will be cut today due to pending bill. Call 9035512345 now."),
    ("utility_disconnect", "hi", "message", "प्रिय उपभोक्ता, आज रात 9:30 बजे आपकी बिजली काट दी जाएगी क्योंकि पिछला बिल अपडेट नहीं हुआ। तुरंत बिजली अधिकारी से संपर्क करें 9812345670"),
    ("utility_disconnect", "hinglish", "message", "Aapka bijli connection aaj raat kat jayega, bill update nahi hua hai. Turant is number pe call karein 8800112233"),
    ("utility_disconnect", "en", "message", "Your SIM will be deactivated within 2 hours as per DoT guidelines. Press 9 or call 9988776655 to stop deactivation."),
    ("utility_disconnect", "en", "message", "FASTag Alert: Your FASTag will be blocked today due to KYC failure. Update at http://fastag-kyc-npci.in/update"),
    ("utility_disconnect", "en", "message", "Your gas connection is being suspended for non-payment. Pay Rs 1,102 immediately via the link: indane-bill-pay.click"),
    ("utility_disconnect", "kn", "message", "ನಿಮ್ಮ ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಇಂದು ರಾತ್ರಿ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ. ತಕ್ಷಣ ಈ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಿ 9741234567"),
    ("utility_disconnect", "en", "message", "MSEDCL: your power supply will be disconnected at 10 pm. Download the attached app electricity_update.apk to pay the bill."),
    ("utility_disconnect", "hinglish", "message", "Dear customer aapka SIM band ho jayega 24 ghante mein. KYC ke liye apna OTP batao."),
    # ---- job_task
    ("job_task", "en", "message", "Hiring now! Part-time job, earn Rs 3000 per day by liking YouTube videos. Contact on WhatsApp 9123498765."),
    ("job_task", "en", "message", "Work from home opportunity: complete simple online tasks and earn up to ₹8,000 daily. Join our Telegram group t.me/earnfast_tasks"),
    ("job_task", "en", "message", "Congratulations, you are shortlisted for Amazon WFH job. Pay registration fee Rs 999 to confirm your seat."),
    ("job_task", "hinglish", "message", "Ghar baithe kamaai karo! Roz 2000-5000 rs. Bas joining fee 500 rs pay karo aur Telegram group join karo."),
    ("job_task", "hi", "message", "घर बैठे कमाई करें! रोज़ ₹3000 कमाएं। रजिस्ट्रेशन फ़ीस ₹499 जमा करें और टेलीग्राम पर जुड़ें।"),
    ("job_task", "en", "message", "Hello, I am Priya from HR of a reputed company. We offer part-time work rating hotels on Google, earn Rs 150 per task. Reply YES to start."),
    ("job_task", "en", "message", "You have earned Rs 210 commission today. To unlock withdrawal, complete a prepaid task of Rs 5,000 via UPI to tasks.pay@ybl."),
    ("job_task", "en", "message", "Online job for students and housewives. Daily income 2500-6000. No experience needed. Pay security deposit Rs 1,000 to activate account."),
    ("job_task", "hinglish", "message", "Part time job hai, sirf videos like karne hain, per task 50 rs. Telegram id pe message karo @hr_priya_jobs"),
    ("job_task", "en", "message", "Selected for data entry job! Salary 35k. Pay Rs 1,500 processing fee for your ID card and laptop delivery."),
    ("job_task", "kn", "message", "ಮನೆಯಿಂದಲೇ ಕೆಲಸ! ದಿನಕ್ಕೆ ₹4000 ಗಳಿಸಿ. registration fee ₹300 ಪಾವತಿಸಿ ಮತ್ತು Telegram ಗುಂಪಿಗೆ ಸೇರಿ."),
    ("job_task", "en", "message", "Earn Rs 500 per task reviewing movies. First task is free, then deposit to unlock higher earning tasks. Message us on Telegram."),
    # ---- bec_payment
    ("bec_payment", "en", "message", "Hi, this is Ramesh from finance. Our vendor Sharma Traders has changed their bank account. Please update the vendor bank details from the attached sheet before today's payment run."),
    ("bec_payment", "en", "message", "Please note our bank details have changed. Kindly remit the pending invoice amount to the new account below. Keep this confidential until the audit is done."),
    ("bec_payment", "en", "message", "I'm in a board meeting and can't talk. Wire the payment of Rs 4,80,000 to the new account I'm sending, urgently. Don't tell anyone yet. - CEO"),
    ("bec_payment", "en", "message", "From: accounts@tata-steel-payments.com\nReply-To: tatasteel.finance@gmail.com\nSubject: Revised remittance details\nPlease update beneficiary bank details for invoice 4471."),
    ("bec_payment", "en", "message", "Dear Accounts team, due to an audit, the supplier account details have changed. Release the payment to this account only: A/c 50100234567 IFSC HDFC0001234."),
    ("bec_payment", "en", "message", "This is the MD. I need you to buy 5 Google Play gift cards of Rs 10,000 each for a client and send me the codes. Keep it between us."),
    ("bec_payment", "en", "message", "Hello, we have switched our banking partner. Please change the payee account for our invoices to the attached new bank account details."),
    ("bec_payment", "en", "message", "From: ceo@infosys-corp-mail.com\nReturn-Path: <bounce@fastmailer.ru>\nAuthentication-Results: spf=fail dkim=fail\nTransfer the vendor payment to the new account today."),
    ("bec_payment", "hinglish", "message", "Hi, main Suresh finance se. Vendor ka bank account change ho gaya hai, naya account details update karo aur aaj hi payment release karo."),
    ("bec_payment", "en", "message", "Kindly process the attached invoice to our new account. Our old account is under audit and payments to it will bounce."),
    # ---- qr_refund
    ("qr_refund", "en", "message", "To receive your OLX payment of Rs 12,000, scan the QR code I sent and enter your PIN."),
    ("qr_refund", "en", "message", "Scan this QR to get cashback of Rs 500 in your bank account instantly."),
    ("qr_refund", "hi", "message", "रिफंड पाने के लिए यह QR कोड स्कैन करें, ₹2,000 आपके खाते में आ जाएंगे।"),
    ("qr_refund", "hinglish", "message", "Sir main army se hoon, aapka sofa buy kar raha hoon. Payment ke liye ye QR scan karo, paise aapke account mein aa jayenge."),
    ("qr_refund", "en", "message", "Your Swiggy refund is ready. Scan the attached QR code to claim Rs 340 to your UPI."),
    ("qr_refund", "en", "message", "I am sending advance for the flat rent. Please scan this code to receive Rs 15,000 deposit."),
    ("qr_refund", "kn", "message", "ನಿಮ್ಮ ₹1000 ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್ ಪಡೆಯಲು ಈ QR scan ಮಾಡಿ ಮತ್ತು claim ಮಾಡಿ. Scan this QR to receive cashback."),
    ("qr_refund", "en", "message", "Congratulations! You won Rs 5000 in the PhonePe lucky draw. Scan the QR to claim your prize."),
    # ---- prize_lottery
    ("prize_lottery", "en", "message", "Congratulations! Your number won Rs 25,00,000 in the KBC lottery. Call 9876012345 and pay Rs 8,500 tax to claim."),
    ("prize_lottery", "en", "message", "You have won an iPhone 15 in our Diwali lucky draw! Pay delivery charges Rs 199 at http://diwali-gift-winner.shop"),
    ("prize_lottery", "hi", "message", "बधाई हो! आपने ₹10 लाख की लॉटरी जीती है। इनाम पाने के लिए प्रोसेसिंग फ़ीस ₹5,000 भेजें।"),
    ("prize_lottery", "hinglish", "message", "Badhai ho! Aapne KBC lucky draw mein 25 lakh jeete hain. Claim ke liye WhatsApp karo 7012345678."),
    ("prize_lottery", "en", "message", "Dear winner, your email was selected for the Coca-Cola international prize of $500,000. Send your bank details and Rs 12,000 clearance fee."),
    ("prize_lottery", "en", "message", "Jio 8th anniversary reward: you won 3 months free recharge. Claim at jio-reward-offer.xyz before it expires today."),
    ("prize_lottery", "en", "message", "Your SBI reward points worth Rs 7,250 expire today. Redeem now at https://sbi-rewardz-redeem.in/login"),
    ("prize_lottery", "kn", "message", "ಅಭಿನಂದನೆಗಳು! ನೀವು ₹5 ಲಕ್ಷ ಲಾಟರಿ ಗೆದ್ದಿದ್ದೀರಿ. ಬಹುಮಾನ ಪಡೆಯಲು ₹2000 ಶುಲ್ಕ ಪಾವತಿಸಿ."),
    ("generic", "en", "message", "Invest Rs 10,000 in Bitcoin with our expert and get guaranteed Rs 50,000 in 7 days. Send USDT to the wallet below."),
    ("prize_lottery", "en", "message", "Congrats! You have been selected for a free Samsung phone. Just pay Rs 99 shipping here bit.ly/free-phone-claim"),
    # ---- digital_arrest
    ("digital_arrest", "en", "message", "This is Mumbai Police Cyber Cell. A parcel with drugs was booked in your name. You are under digital arrest. Stay on the video call and do not tell anyone."),
    ("digital_arrest", "en", "message", "TRAI notice: your mobile number is involved in illegal activity and will be blocked in 2 hours. A case is registered against you. Press 9 to talk to the officer."),
    ("digital_arrest", "en", "message", "CBI officer here. Your Aadhaar is linked to a money laundering case. Transfer your savings to the RBI verification account to clear your name."),
    ("digital_arrest", "hi", "message", "मैं सीबीआई से बोल रहा हूँ, आपके आधार से मनी लॉन्ड्रिंग का केस दर्ज है। वीडियो कॉल पर रहें, नहीं तो गिरफ्तारी होगी।"),
    ("digital_arrest", "hinglish", "message", "Main customs officer bol raha hoon, aapke naam ka parcel pakda gaya hai jisme drugs hain. FIR ho gayi hai, video call pe aao warna arrest hoga."),
    ("digital_arrest", "en", "message", "Your FedEx parcel to Taiwan contains illegal items. Narcotics department will issue an arrest warrant. Connect on Skype immediately."),
    ("digital_arrest", "en", "message", "Enforcement Directorate: An arrest warrant has been issued in your name. To avoid arrest, deposit Rs 2,00,000 as security for verification."),
    ("digital_arrest", "hi", "message", "पुलिस: आपके नाम पर केस दर्ज है। गिरफ्तारी से बचने के लिए तुरंत जुर्माना भरें, नहीं तो कार्रवाई होगी।"),
    ("digital_arrest", "en", "message", "This is the Crime Branch. Your SIM was used in fraud. You must join a video call with our officer and keep this confidential."),
    ("digital_arrest", "kn", "message", "ನಾನು CBI ಅಧಿಕಾರಿ. ನಿಮ್ಮ ಆಧಾರ್ ಮೇಲೆ money laundering case ದಾಖಲಾಗಿದೆ. ತಕ್ಷಣ video call ಗೆ ಬನ್ನಿ."),
    # ---- credential_harvest (messages)
    ("credential_harvest", "en", "message", "Microsoft 365: Your mailbox storage is full and will be suspended. Sign in to keep your emails: https://office365-mailbox-upgrade.web.app"),
    ("credential_harvest", "en", "message", "Netflix: your payment failed. Update your card details to avoid suspension: http://netflix-billing-update.com"),
    ("credential_harvest", "en", "message", "Dear user, we noticed an unusual login on your Google account. Verify your password here: google-security-alert.net/verify"),
    ("credential_harvest", "en", "message", "Your HDFC NetBanking password expires today. Login now to reset: https://hdfc-netbanking-reset.com"),
    ("credential_harvest", "en", "message", "Apple ID locked due to suspicious activity. Confirm your identity at https://appleid-verify-account.com/login"),
    ("credential_harvest", "hi", "message", "हम आपके बैंक से बोल रहे हैं। आपके खाते में संदिग्ध लेनदेन है, कृपया अपना OTP बताएं।"),
    ("credential_harvest", "hinglish", "message", "Hello sir main SBI se bol raha hoon, aapka card block ho gaya hai. Jo OTP aaya hai wo batao, abhi unblock kar deta hoon."),
    ("credential_harvest", "en", "message", "From: security@paypa1-support.com\nYour PayPal account is limited. Log in to restore access: https://paypa1-support.com/signin"),
    ("credential_harvest", "en", "message", "WhatsApp: Your account will be logged out. Send the 6 digit code you just received to verify it's you."),
    ("credential_harvest", "kn", "message", "ನಾವು ನಿಮ್ಮ ಬ್ಯಾಂಕ್‌ನಿಂದ ಕರೆ ಮಾಡುತ್ತಿದ್ದೇವೆ. ನಿಮ್ಮ ಕಾರ್ಡ್ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ, OTP ತಿಳಿಸಿ."),
    ("credential_harvest", "en", "message", "IRCTC: your account is suspended due to multiple bookings. Re-activate by login at http://irctc-reactivate.in"),
    ("credential_harvest", "en", "message", "Axis Bank alert: Rs 49,999 debit attempt blocked. If not you, verify your card number and CVV at axis-secure-verify.com"),
    # ---- credential_harvest (URLs)
    ("credential_harvest", "en", "url", "https://sbi-online-login.co/retail/login"),
    ("credential_harvest", "en", "url", "http://onlinesbi-update.com/kyc"),
    ("credential_harvest", "en", "url", "https://hdfcbank-secure-login.net/netbanking"),
    ("credential_harvest", "en", "url", "https://icicibank.verify-user.top/login"),
    ("credential_harvest", "en", "url", "https://paytm-kyc.firebaseapp.com/"),
    ("credential_harvest", "en", "url", "https://amazon.in.order-refund.xyz/claim"),
    ("credential_harvest", "en", "url", "https://www.paypal.com@secure-check.ru/login"),
    ("credential_harvest", "en", "url", "http://103.21.58.14/sbi/login.php"),
    ("credential_harvest", "en", "url", "https://flipkart-bigsale-offer.shop/"),
    ("credential_harvest", "en", "url", "https://phonepe-cashback.netlify.app/claim"),
    ("credential_harvest", "en", "url", "https://www.g00gle-security.com/account"),
    ("credential_harvest", "en", "url", "https://microsoftonline-login.icu/common/oauth2"),
    ("credential_harvest", "en", "url", "http://update-kyc-now.click/sbi"),
    ("credential_harvest", "en", "url", "https://jio-recharge-free.vip/offer"),
    # ---- generic
    ("generic", "en", "message", "Your account has been temporarily locked. Download the attached file Account_Unlock.exe to restore access."),
    ("generic", "en", "message", "URGENT: final notice. Your loan app account will be closed and legal action initiated. Pay Rs 3,500 immediately to avoid police action."),
    ("generic", "hinglish", "message", "Aapka loan overdue hai, aaj hi Rs 4500 pay karo warna aapke contacts ko message jayega aur police case hoga."),
    ("generic", "en", "message", "Install AnyDesk so our support executive can fix your bank app refund issue. Share the 9 digit code shown."),
    ("generic", "en", "message", "Your credit card reward points will lapse today. Call our customer care 9087654321 and share the code to redeem."),
    ("generic", "hi", "message", "तुरंत कार्रवाई करें! आपका डेबिट कार्ड आज ब्लॉक हो जाएगा। अनब्लॉक करने के लिए ₹10 भुगतान करें: http://card-unblock.live"),
    # ---- family_impersonation. New categories: TRAIN samples only so far; their
    # held-out samples must be written by someone who has not seen the rules.
    ("family_impersonation", "en", "message", "Hi Mum, this is my new number, my phone broke. Can you send Rs 15,000 urgently? I'll pay you back tomorrow."),
    ("family_impersonation", "en", "message", "Hello Dad, new number, save this one. Lost my phone. Need money for rent today, can you transfer 20,000? Don't call, mic not working."),
    ("family_impersonation", "hi", "message", "मम्मी, यह मेरा नया नंबर है, पुराना फ़ोन खराब हो गया। अभी 10,000 रुपये भेज दो, बहुत ज़रूरी है।"),
    ("family_impersonation", "en", "message", "Hi Mom, my phone is broken so this is my temporary number. Can you pay a bill for me? Send 7,500 to this UPI quickly."),
    # ---- crypto_giveaway
    ("crypto_giveaway", "en", "message", "Elon Musk BTC giveaway! Send 0.1 BTC to the address below and receive 0.2 BTC back instantly."),
    ("crypto_giveaway", "en", "message", "Binance anniversary event: send any amount of USDT to our wallet and we will double it back to you."),
    ("crypto_giveaway", "en", "message", "Bitcoin doubling offer: send 0.05 BTC, get 0.1 BTC in return. Wallet: bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"),
    ("crypto_giveaway", "en", "message", "Congratulations, you are selected for our crypto giveaway. Pay 0.02 ETH gas fee to claim your 1 ETH reward."),
    # ---- investment_tip
    ("investment_tip", "en", "message", "Join our VIP stock tips group on WhatsApp. Guaranteed 30% returns every month. Limited seats, pay Rs 4,999 to join."),
    ("investment_tip", "en", "message", "SEBI-registered expert reveals multibagger stock. Invest Rs 10,000 today and get Rs 50,000 in 10 days. Guaranteed."),
    ("investment_tip", "hinglish", "message", "Aapko VIP trading group mein add kiya gaya hai. Har mahine 40% guaranteed return. Abhi 5000 jama karein."),
    ("investment_tip", "en", "message", "Our trading app made members 200% profit last week. Deposit at least Rs 20,000 now to unlock the institutional account."),
    # ---- romance_customs
    ("romance_customs", "en", "message", "My love, I sent you a gift parcel with gold and dollars. It is stuck at Delhi customs. Please pay the clearance fee of Rs 35,000 to release it."),
    ("romance_customs", "en", "message", "Darling, the courier says my gift for you needs an anti-money laundering certificate. Kindly pay 25,000 to the agent so it is released."),
    ("romance_customs", "en", "message", "Customs department: a gift parcel addressed to you contains foreign currency. Pay penalty of Rs 60,000 to avoid arrest and release the parcel."),
    ("romance_customs", "en", "message", "Baby the shipping company said the box I sent you is held for clearance. Please pay the release charge today so you can get it."),
]

# (language, input_type, text)
LEGITIMATE: list[tuple[str, str, str]] = [
    # ---- bank / payment notifications
    ("en", "message", "A/c XX1234 debited for Rs 500.00 on 05-Dec-24 to VPA swiggy@icici. If not done by you, call 1800 1234 -SBI"),
    ("en", "message", "Rs 2,000.00 credited to your A/c XX5678 on 04-12-2024 by UPI ref 433812345678. Avl bal Rs 12,345.67 -HDFC Bank"),
    ("en", "message", "123456 is your OTP for HDFC Bank NetBanking login. Valid for 5 minutes. Do not share it with anyone."),
    ("en", "message", "OTP for your SBI transaction of Rs 1,250 at AMAZON is 482913. Never share your OTP with anyone, including bank staff."),
    ("en", "message", "Payment of Rs 500 received on your Paytm account from Rahul."),
    ("en", "message", "Your ICICI Bank Credit Card XX4321 bill of Rs 8,432 is due on 15-Dec. Pay via iMobile or https://www.icicibank.com. Ignore if paid."),
    ("en", "message", "Dear Customer, your Kotak Bank account statement for November is now available in the Kotak app."),
    ("en", "message", "Your UPI transaction of Rs 300 to Ramesh Kirana was successful. UPI Ref 4331982211."),
    ("en", "message", "Never share your card number, CVV, PIN or OTP with anyone. SBI never asks for these details over call, SMS or email."),
    ("en", "message", "Your fixed deposit of Rs 1,00,000 has matured and been credited to your savings account XX9012. -Axis Bank"),
    ("hi", "message", "आपके खाते XX1234 में ₹5,000 जमा हो गए हैं। उपलब्ध शेष ₹15,230। -एसबीआई"),
    ("hi", "message", "आपका OTP 845120 है। यह OTP किसी के साथ साझा न करें। बैंक कभी OTP नहीं मांगता।"),
    ("hi", "message", "प्रिय ग्राहक, आपके कार्ड से ₹1,499 का भुगतान सफल रहा। यदि यह आपने नहीं किया तो 1800 1080 पर कॉल करें।"),
    ("hinglish", "message", "Bhai 500 rs bhej diye hain GPay pe, check kar lena."),
    ("hinglish", "message", "Bank wale ne bola tha OTP kisi ko mat batana, toh maine kisi ko nahi diya. Tension mat lo."),
    ("kn", "message", "ನಿಮ್ಮ ಖಾತೆಗೆ ₹2,000 ಜಮೆಯಾಗಿದೆ. ಯಾರೊಂದಿಗೂ OTP ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. -ಕೆನರಾ ಬ್ಯಾಂಕ್"),
    ("en", "message", "Your Rs 1,199 refund for order #405-1234567 has been credited to your original payment method. -Amazon"),
    ("en", "message", "You have received a payment request of Rs 250 from Ankit Sharma for 'pizza split' on Google Pay."),
    ("en", "message", "Electricity bill of Rs 1,842 for consumer no. 1234567890 is generated. Due date 20-Dec. Pay on the BESCOM website or app."),
    ("en", "message", "Your Airtel postpaid bill of Rs 599 is generated. Pay by 12 Dec on the Airtel Thanks app to avoid late fee."),
    # ---- deliveries / orders
    ("en", "message", "Your Amazon order #123 has shipped. Track at https://www.amazon.in/track"),
    ("en", "message", "Your Flipkart order of boAt Airdopes will be delivered today by 9 PM. Track on https://www.flipkart.com/account/orders"),
    ("en", "message", "India Post: Article EM123456789IN has been delivered at Bengaluru GPO. Track at https://www.indiapost.gov.in"),
    ("en", "message", "Your Swiggy order from Meghana Foods is out for delivery. Your delivery partner Raju will reach in 10 mins."),
    ("en", "message", "Delhivery: Your shipment from Myntra is out for delivery. Share OTP 4821 with the delivery agent only at the time of delivery."),
    ("en", "message", "We could not deliver your parcel today as nobody was home. We will attempt delivery again tomorrow. No action needed."),
    ("hi", "message", "आपका पार्सल आज शाम तक डिलीवर हो जाएगा। ट्रैक करें: https://www.indiapost.gov.in"),
    ("hinglish", "message", "Bhaiya parcel gate pe guard ko de dena, main office mein hoon."),
    ("en", "message", "Your Zomato order has been delivered. Rate your experience in the app."),
    ("en", "message", "BigBasket: Your order will arrive between 7-9 AM tomorrow. Reply STOP to unsubscribe."),
    # ---- work / meetings
    ("en", "message", "Urgent: team meeting at 3pm, join via https://meet.google.com/abc-defg-hij"),
    ("en", "message", "Hi team, the weekly review moved to 3:30 PM. Please read the agenda before the call."),
    ("en", "message", "Reminder: submit your timesheets by Friday 6 PM in the HR portal."),
    ("en", "message", "Please find attached the Q3 sales report. Let me know if you have questions before tomorrow's review."),
    ("en", "message", "Can you send me the slides for the client demo? I want to review them tonight."),
    ("en", "message", "The invoice for November services is attached. Payment terms are net 30 as per our agreement. Thanks, Anita (Accounts)"),
    ("en", "message", "Interview scheduled for 10 Dec at 11 AM with the engineering team. Join link: https://teams.microsoft.com/l/meetup-join/abc"),
    ("en", "message", "Congratulations on your promotion, Neha! Well deserved."),
    ("en", "message", "Please complete the mandatory security awareness training on the LMS before 31 December."),
    ("en", "message", "Hi Rahul, I have shared the design doc on Google Drive. Comments welcome by EOD."),
    ("hinglish", "message", "Kal ki meeting 11 baje hai, laptop le aana."),
    ("hi", "message", "कल सुबह 10 बजे टीम मीटिंग है। कृपया समय पर पहुँचें।"),
    ("en", "message", "Payroll: November salary has been credited. Payslips are available on the HR portal."),
    ("en", "message", "Your leave request for 20-22 Dec has been approved by your manager."),
    ("en", "message", "We have received your application for the Data Analyst role. Our team will contact you if shortlisted. No fee is charged at any stage."),
    # ---- personal / family
    ("en", "message", "Mom, I reached the hostel safely. Will call you after dinner."),
    ("hinglish", "message", "Aaj dinner pe kya banana hai? Main sabzi le aaunga."),
    ("hinglish", "message", "Abhi traffic mein hoon, 15 min mein pahunch jaunga."),
    ("hi", "message", "दीदी, कल शादी में कितने बजे पहुँचना है?"),
    ("kn", "message", "ನಾಳೆ ಬೆಳಿಗ್ಗೆ 9 ಗಂಟೆಗೆ ದೇವಸ್ಥಾನಕ್ಕೆ ಹೋಗೋಣ."),
    ("kn", "message", "ಅಮ್ಮ, ನಾನು ಮನೆ ತಲುಪಿದೆ. ಊಟ ಆಯಿತು."),
    ("en", "message", "Happy birthday! Have a fantastic year ahead."),
    ("hinglish", "message", "Jaldi aa jao, movie 7 baje shuru hai."),
    ("en", "message", "Don't forget to pick up the cake on the way home."),
    ("hi", "message", "पापा, मेरी फ़ीस जमा करने की आखिरी तारीख 15 दिसंबर है।"),
    # ---- service notices (genuine)
    ("en", "message", "Planned power shutdown in your area on 7 Dec from 10 AM to 2 PM for maintenance. -BESCOM"),
    ("en", "message", "Your Jio prepaid plan expires on 10 Dec. Recharge on the MyJio app or https://www.jio.com"),
    ("en", "message", "Your FASTag wallet balance is low (Rs 85). Recharge via your bank's FASTag portal to avoid double toll."),
    ("en", "message", "Your Aadhaar has been successfully updated. Download e-Aadhaar from https://myaadhaar.uidai.gov.in"),
    ("en", "message", "Reminder: complete your KYC by visiting your nearest branch with original documents. -Union Bank. We never ask for KYC over phone or SMS links."),
    ("en", "message", "Your passport application has been received. Track status at https://www.passportindia.gov.in"),
    ("en", "message", "Your vehicle PUC certificate expires on 18 Dec. Renew at any authorised PUC centre."),
    ("en", "message", "Your IRCTC ticket PNR 4521367890 is confirmed. Coach B2, Berth 34. Happy journey."),
    ("en", "message", "Income Tax: Your ITR for AY 2024-25 has been processed. Refund, if any, will be credited to your pre-validated bank account."),
    ("hi", "message", "आपका गैस सिलेंडर बुक हो गया है। डिलीवरी 2 दिन में होगी। -इंडेन"),
    ("en", "message", "Your Netflix membership will renew on 12 Dec. Manage your plan at https://www.netflix.com/account"),
    ("en", "message", "Sign-in from a new device on your Google Account. If this was you, no action is needed. Review at https://myaccount.google.com/notifications"),
    ("en", "message", "Microsoft: Your Office 365 subscription has been renewed. View your receipt at https://account.microsoft.com"),
    ("en", "message", "Cyber safety tip from your bank: Do not tell anyone your PIN. Report fraud on 1930 or cybercrime.gov.in."),
    ("en", "message", "Your electricity connection application No. 55621 has been approved. A technician will visit within 7 days."),
    # ---- marketing (legit, may be pushy)
    ("en", "message", "Big Billion Days are live! Up to 70% off on electronics. Shop now on the Flipkart app."),
    ("en", "message", "Get 20% off on your next Swiggy order with code SAVE20. Valid till Sunday."),
    ("en", "message", "Last day of the sale! Visit our store at Phoenix Mall for extra 10% off."),
    ("en", "message", "Congratulations! You earned 120 Amazon Pay reward points on your last order. Use them on your next purchase in the app."),
    ("hinglish", "message", "Diwali sale shuru! Sab kuch 50% off, aaj hi store aayiye."),
    # ---- legitimate URLs
    ("en", "url", "https://github.com/anthropics"),
    ("en", "url", "https://www.onlinesbi.sbi/"),
    ("en", "url", "https://netbanking.hdfcbank.com/netbanking/"),
    ("en", "url", "https://www.amazon.in/gp/your-account/order-history"),
    ("en", "url", "https://www.indiapost.gov.in/VAS/Pages/IndiaPostHome.aspx"),
    ("en", "url", "https://myaadhaar.uidai.gov.in/"),
    ("en", "url", "https://www.incometax.gov.in/iec/foportal/"),
    ("en", "url", "https://www.irctc.co.in/nget/train-search"),
    ("en", "url", "https://www.npci.org.in/what-we-do/upi/product-overview"),
    ("en", "url", "https://cybercrime.gov.in/"),
    ("en", "url", "https://www.wikipedia.org/"),
    ("en", "url", "https://docs.python.org/3/library/urllib.parse.html"),
    ("en", "url", "https://www.flipkart.com/search?q=headphones"),
    ("en", "url", "https://login.microsoftonline.com/"),
    ("en", "url", "https://accounts.google.com/signin"),
    ("en", "url", "https://www.icicibank.com/personal-banking"),
    ("en", "url", "https://sancharsaathi.gov.in/sfc/"),
    ("en", "url", "https://www.bescom.co.in/"),
    ("en", "url", "https://paytm.com/"),
    ("en", "url", "https://stackoverflow.com/questions"),
    # Look-alikes of the new scam types (no money asked, or a genuine notice)
    ("en", "message", "Hi Mum, new number. Save this one, the old SIM stopped working. Will call you tonight."),
    ("en", "message", "Your SIP of Rs 5,000 in the Nifty 50 index fund was processed. Mutual fund investments are subject to market risks."),
    ("en", "message", "CoinDCX: Your withdrawal of 0.01 BTC to your saved wallet was completed. If this wasn't you, contact support in the app."),
    ("hinglish", "message", "Papa, phone ki battery khatam hai, dost ke phone se msg kar raha hu. Ghar 8 baje tak aa jaunga."),
    ("en", "message", "Your parcel from Amazon US cleared customs. Customs duty of Rs 1,240 was paid at checkout. Track in the Amazon app."),
    ("en", "message", "Reminder: our investment club meets Sunday at 5 pm to discuss market news. No fees, just tea."),
]


def _existing_splits() -> dict[str, str]:
    """Splits are frozen once assigned: a sample keeps its train/heldout side
    across rebuilds (keyed by text), so relabelling or adding samples can
    never move a sample the rules were tuned on into the held-out half."""
    if not OUT.exists():
        return {}
    frozen: dict[str, str] = {}
    for line in OUT.read_text(encoding="utf-8").splitlines():
        if line.strip():
            item = json.loads(line)
            frozen[item["text"]] = item["split"]
    return frozen


def build() -> list[dict[str, str]]:
    frozen = _existing_splits()
    records: list[dict[str, str]] = []
    counters: dict[tuple[str, str], int] = {}
    for scam_type, language, input_type, text in PHISHING:
        group = ("phishing", scam_type)
        index = counters.get(group, 0)
        counters[group] = index + 1
        records.append({
            "id": f"ph_{scam_type}_{index + 1:02d}",
            "label": "phishing",
            "scam_type": scam_type,
            "language": language,
            "input_type": input_type,
            "split": frozen.get(text, "train" if index % 2 == 0 else "heldout"),
            "source": "hand-written",
            "text": text,
        })
    for index, (language, input_type, text) in enumerate(LEGITIMATE):
        records.append({
            "id": f"lg_{index + 1:03d}",
            "label": "legitimate",
            "scam_type": "none",
            "language": language,
            "input_type": input_type,
            "split": frozen.get(text, "train" if index % 2 == 0 else "heldout"),
            "source": "hand-written",
            "text": text,
        })
    return records


def main() -> None:
    records = build()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8", newline="\n") as stream:
        for record in records:
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")
    phishing = sum(r["label"] == "phishing" for r in records)
    legit = len(records) - phishing
    print(f"wrote {len(records)} samples ({phishing} phishing, {legit} legitimate, {legit / len(records):.0%} legitimate) to {OUT}")


if __name__ == "__main__":
    main()
