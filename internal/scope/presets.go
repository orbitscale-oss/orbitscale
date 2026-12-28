package scope

import (
	"slices"
	"strings"
)

// Port presets adapted from reconFTW (MIT, six2dez):
// https://github.com/six2dez/reconftw
//
// reconFTW keeps certificate-transparency probing and uncommon web ports in
// small curated lists instead of scanning the full range. Orbitscale uses the same
// idea for its checkup profiles, but every list is sorted, deduplicated and
// bounded by the normal port parser.
var tlsPorts = []int{
	21, 22, 25, 80, 110, 135, 143, 261, 271, 324, 443, 448, 465, 563, 614, 631,
	636, 664, 684, 695, 832, 853, 854, 990, 993, 989, 992, 994, 995, 1129, 1131,
	1184, 2083, 2087, 2089, 2096, 2221, 2252, 2376, 2381, 2478, 2479, 2482, 2484,
	2679, 2762, 3077, 3078, 3183, 3191, 3220, 3269, 3306, 3410, 3424, 3471, 3496,
	3509, 3529, 3539, 3535, 3660, 36611, 3713, 3747, 3766, 3864, 3885, 3995, 3896,
	4031, 4036, 4062, 4064, 4081, 4083, 4116, 4335, 4336, 4536, 4590, 4740, 4843,
	4849, 5443, 5007, 5061, 5321, 5349, 5671, 5783, 5868, 5986, 5989, 5990, 6209,
	6251, 6443, 6513, 6514, 6619, 6697, 6771, 7202, 7443, 7673, 7674, 7677, 7775,
	8243, 8443, 8991, 8989, 9089, 9295, 9318, 9443, 9444, 9614, 9802, 10161, 10162,
	11751, 12013, 12109, 14143, 15002, 16995, 41230, 16993, 20003,
}

var uncommonPorts = []int{
	81, 300, 591, 593, 832, 981, 1010, 1311, 1099, 2082, 2095, 2096, 2480, 3000,
	3001, 3002, 3003, 3128, 3333, 4243, 4567, 4711, 4712, 4993, 5000, 5104, 5108,
	5280, 5281, 5601, 5800, 6543, 7000, 7001, 7396, 7474, 8000, 8001, 8008, 8014,
	8042, 8060, 8069, 8080, 8081, 8083, 8088, 8090, 8091, 8095, 8118, 8123, 8172,
	8181, 8222, 8243, 8280, 8281, 8333, 8337, 8443, 8500, 8834, 8880, 8888, 8983,
	9000, 9001, 9043, 9060, 9080, 9090, 9091, 9092, 9200, 9443, 9502, 9800, 9981,
	10000, 10250, 11371, 12443, 15672, 16080, 17778, 18091, 18092, 20720, 32000,
	55440, 55672,
}

var webAdminPorts = []int{
	22, 80, 443, 3000, 5000, 5601, 5984, 6443, 8000, 8008, 8080, 8081, 8086,
	8443, 8500, 8888, 9000, 9090, 9200, 9443, 2375, 2379,
}

var webMinPorts = []int{80, 443, 8080, 8443}

var presetAliases = map[string]string{
	"tls_ports":          "tls",
	"uncommon_ports_web": "uncommon",
	"uncommon-web":       "uncommon",
	"top_web_admin":      "web_admin",
	"top-web-admin":      "web_admin",
	"web-admin":          "web_admin",
	"web-min":            "web_min",
}

// Preset returns a copy of a named port preset. It is used by checkup profiles
// and by callers that want to render the exact list without parsing a string.
func Preset(name string) []int {
	name = strings.ToLower(strings.TrimSpace(name))
	if canonical, ok := presetAliases[name]; ok {
		name = canonical
	}
	list, ok := presets[name]
	if !ok {
		return nil
	}
	return slices.Clone(list)
}
