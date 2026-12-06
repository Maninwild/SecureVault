/* Optional YARA rules for SecureVault uploads.
   The vault already checks uploads with its built-in signature rules. If you also install the yara-python
   package (pip install yara-python), every .yar file in this folder is applied to uploads as well. */

rule Ransom_Note_Text
{
    meta:
        description = "Text typical of ransom notes"
    strings:
        $a = "your files have been encrypted" nocase
        $b = "bitcoin" nocase
        $c = "decryption key" nocase
    condition:
        $a and ($b or $c)
}

rule Mimikatz_Strings
{
    meta:
        description = "Strings from the Mimikatz credential-dumping tool"
    strings:
        $a = "sekurlsa::logonpasswords" nocase
        $b = "gentilkiwi" nocase
    condition:
        any of them
}
