include("compat.inc");
if (description)
{
  script_id(10001);
  script_cve_id("CVE-2008-5161");
  name["english"] = "OpenSSH Local Check";
  script_name(english:name["english"]);
  script_set_attribute(attribute:"plugin_type", value:"local");
  exit(0);
}
