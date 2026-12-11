include("compat.inc");
if (description)
{
  script_id(70658);
  script_version("1.12");
  script_cve_id("CVE-2008-5161");
  script_xref(name:"CERT", value:"958563");
  script_name(english:"SSH Server CBC Mode Ciphers Enabled");
  script_set_attribute(attribute:"synopsis", value:"The SSH server is configured to use Cipher Block Chaining.");
  script_set_attribute(attribute:"description", value:"The SSH server is configured to support Cipher Block Chaining (CBC) encryption. This may allow an attacker to recover the plaintext message from the ciphertext.");
  script_set_attribute(attribute:"see_also", value:"https://www.openssh.com/txt/cbc.adv
https://nvd.nist.gov/vuln/detail/CVE-2008-5161");
  script_set_attribute(attribute:"solution", value:"Contact the vendor or consult product documentation to disable CBC mode cipher encryption, and enable CTR or GCM cipher mode encryption.");
  script_set_attribute(attribute:"risk_factor", value:"Low");
  script_set_attribute(attribute:"cvss3_base_score", value:"3.7");
  script_set_attribute(attribute:"plugin_type", value:"remote");
  script_end_attributes();
  script_category(ACT_GATHER_INFO);
  script_family(english:"Misc.");
  script_dependencies("ssh_detect.nasl", "ssh_supported_algorithms.nasl");
  exit(0);
}
port = get_kb_item("Services/ssh");
