/**
 * Sample inputs for the phishing checker. Domains are fictional lookalikes
 * (scams) or the genuine brand domains (legitimate). Nothing here is opened.
 */
export interface PhishingSample {
  id: string;
  label: string;
  label_hi: string;
  kind: "scam" | "legit" | "email";
  text: string;
}

export const PHISHING_SAMPLES: PhishingSample[] = [
  {
    id: "kyc",
    label: "SBI KYC update",
    label_hi: "SBI KYC अपडेट",
    kind: "scam",
    text: "Dear customer, your SBI YONO account will be blocked today. Update your PAN/KYC now: http://sbi-kyc-update.in/login",
  },
  {
    id: "upi-refund",
    label: "UPI refund (Hindi)",
    label_hi: "UPI रिफंड (हिंदी)",
    kind: "scam",
    text: "आपका UPI रिफंड ₹4,999 रुका हुआ है। आज ही लिंक खोलें और OTP साझा करें, नहीं तो बैंक खाता बंद होगा: http://paytm-refund-support.in/claim",
  },
  {
    id: "parcel",
    label: "India Post parcel",
    label_hi: "इंडिया पोस्ट पार्सल",
    kind: "scam",
    text: "India Post: Your package is held at our warehouse due to incomplete address. Pay Rs 25 redelivery fee within 24 hours: https://indiapost-redeliver.top/in",
  },
  {
    id: "electricity",
    label: "Electricity disconnection",
    label_hi: "बिजली कटने की धमकी",
    kind: "scam",
    text: "Dear consumer, your electricity connection will be disconnected tonight at 9:30 PM because your previous month bill was not updated. Please call our electricity officer 9876512345 immediately.",
  },
  {
    id: "job",
    label: "WFH job / Telegram",
    label_hi: "घर से काम / टेलीग्राम",
    kind: "scam",
    text: "Congratulations! You are selected for a part-time WFH job. Earn Rs 5,000 daily by liking YouTube videos. Join our Telegram group now and pay a registration fee of Rs 500 via UPI to start.",
  },
  {
    id: "qr",
    label: "QR to 'receive' refund",
    label_hi: "रिफंड पाने के लिए QR",
    kind: "scam",
    text: "Hello sir, I am from OLX buyer side. I have sent the payment. Scan this QR code and enter your UPI PIN to receive Rs 12,000 in your account.",
  },
  {
    id: "bec",
    label: "CEO / vendor bank change",
    label_hi: "CEO / वेंडर बैंक बदलाव",
    kind: "scam",
    text: "Hi, this is Rajesh (CEO). I am in a board meeting and can't talk. Please update the vendor bank details to the new account in the attached sheet and release the Rs 4,80,000 payment today. Keep this confidential.",
  },
  {
    id: "legit-otp",
    label: "Real bank OTP",
    label_hi: "असली बैंक OTP",
    kind: "legit",
    text: "123456 is your OTP for HDFC Bank NetBanking login. Valid for 5 mins. Do not share it with anyone. -HDFC Bank",
  },
  {
    id: "legit-order",
    label: "Real order update",
    label_hi: "असली ऑर्डर अपडेट",
    kind: "legit",
    text: "Your Amazon order #405-1234567 has shipped and will arrive on Thursday. Track it at https://www.amazon.in/gp/your-account/order-history",
  },
  {
    id: "email-mailbox",
    label: "Email: mailbox password",
    label_hi: "ईमेल: मेलबॉक्स पासवर्ड",
    kind: "email",
    text: [
      "From: IT Service Desk <it-support@corp-mailadmin.com>",
      "Reply-To: helpdesk.verify@gmail.com",
      "Subject: Action required: mailbox storage full",
      "",
      "Your mailbox has reached its limit and incoming mail will be suspended within 24 hours.",
      "Verify your password at https://outlook-mailbox-upgrade.web.app/login to keep your account active.",
      "",
      "IT Service Desk",
    ].join("\n"),
  },
  {
    id: "email-invoice",
    label: "Email: urgent vendor payment",
    label_hi: "ईमेल: तुरंत वेंडर भुगतान",
    kind: "email",
    text: [
      "From: Accounts Payable <accounts@tatasteel-in.com>",
      "Reply-To: finance.tata@gmail.com",
      "Subject: URGENT - revised bank details for invoice INV-2291",
      "",
      "Dear team,",
      "Our bank account has changed due to an audit. Please transfer the pending amount of Rs 6,25,000 to the new account below today and confirm by email. Do not call the old number.",
      "A/c 50100234567812, IFSC HDFC0001234",
    ].join("\n"),
  },
];
