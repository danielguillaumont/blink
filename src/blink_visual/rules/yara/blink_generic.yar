/*
  Blink bundled YARA rules: generic e-skimming patterns, not signatures of specific kits.

  Each rule sets meta.severity (info, low, medium, high or critical); Blink reports a match as
  scripts.yara_match at that severity unless a project rule says otherwise. Rules run on the raw
  script and, when deobfuscation changed it, on Blink's deobfuscated text (findings are the union).
*/

rule Blink_PaymentField_And_Exfil_API
{
    meta:
        description = "Refers to payment-card fields and contains a network send API"
        severity = "medium"
    strings:
        $field_a = "cc-number" nocase
        $field_b = "cardnumber" nocase
        $field_c = "card_number" nocase
        $field_d = "card-number" nocase
        $field_e = "cc-csc" nocase
        $field_f = "security_code" nocase
        $field_g = /["'#\[=]cvv2?["'\]]/ nocase
        $send_a = "sendBeacon"
        $send_b = "XMLHttpRequest"
        $send_c = /fetch\s*\(/
        $send_d = /new\s+Image\s*\(/
        $send_e = "WebSocket("
    condition:
        filesize < 5MB and any of ($field_*) and any of ($send_*)
}

rule Blink_Field_Values_Encoded_For_Exfil
{
    meta:
        description = "Collects input values, encodes them (btoa / JSON) and sends them"
        severity = "high"
    strings:
        $collect_a = /querySelectorAll\s*\(\s*["'](input|select|textarea)/
        $collect_b = /new\s+FormData\s*\(/
        $collect_c = ".elements"
        $value = ".value"
        $encode_a = /btoa\s*\(/
        $encode_b = /JSON\.stringify\s*\(/
        $encode_c = /encodeURIComponent\s*\(/
        $send_a = "sendBeacon"
        $send_b = /\.open\s*\(\s*["']POST["']/ nocase
        $send_c = /new\s+Image\s*\(\s*\)\s*\.src\s*=/
        $send_d = /fetch\s*\(/
    condition:
        filesize < 5MB and any of ($collect_*) and $value and any of ($encode_*) and any of ($send_*)
}

rule Blink_Eval_Of_Decoded_String
{
    meta:
        description = "Executes a decoded string (eval / Function of atob, unescape or fromCharCode)"
        severity = "high"
    strings:
        $eval_a = /\beval\s*\(\s*(window\.)?(atob|unescape|decodeURIComponent)\s*\(/
        $eval_b = /\bFunction\s*\(\s*(window\.)?(atob|unescape)\s*\(/
        $eval_c = /\beval\s*\(\s*String\.fromCharCode\s*\(/
        $eval_d = /setTimeout\s*\(\s*(window\.)?atob\s*\(/
    condition:
        filesize < 5MB and any of them
}
