package panel

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/PoriyaVali/V2bX/conf"
	"github.com/go-resty/resty/v2"
)

// userAgent names this build on every request to the panel.
//
// It used to be resty's default, "go-resty/2.16.5 (...)", identical on every
// node and every release, so the panel - and whoever reads its access log -
// had no way to tell which nodes still ran an old build after an update was
// rolled out. Set once at startup by SetVersion, before any client exists.
var userAgent = "V2bX"

// Bound uncompressed panel responses, including error pages. User lists use
// the same budget through their streaming reader below.
const maxPanelResponseBytes = 64 << 20

// SetVersion makes every panel client created afterwards identify itself as
// "V2bX/<version>". Call it before New; clients already built keep their header.
func SetVersion(version string) {
	if version = strings.TrimSpace(version); version != "" {
		userAgent = "V2bX/" + version
	}
}

// Panel is the interface for different panel's api.

type Client struct {
	client           *resty.Client
	APIHost          string
	APISendIP        string
	Token            string
	NodeType         string
	NodeId           int
	nodeEtag         string
	userEtag         string
	responseBodyHash string
	UserList         *UserListBody
	AliveMap         *AliveMap
}

func New(c *conf.ApiConfig) (*Client, error) {
	var client *resty.Client
	if c.APISendIP != "" {
		client = resty.NewWithLocalAddr(&net.TCPAddr{
			IP: net.ParseIP(c.APISendIP),
		})
	} else {
		client = resty.New()
	}
	client.SetHeader("User-Agent", userAgent)
	client.SetLogger(panelLogger{token: c.Key})
	client.SetResponseBodyLimit(maxPanelResponseBytes)
	client.SetRetryCount(3)
	if c.Timeout > 0 {
		client.SetTimeout(time.Duration(c.Timeout) * time.Second)
	} else {
		client.SetTimeout(5 * time.Second)
	}
	client.OnError(func(req *resty.Request, err error) {
		var v *resty.ResponseError
		if errors.As(err, &v) {
			// v.Response contains the last response from the server
			// v.Err contains the original error
			if v.Err != nil {
				logrus.Error(redactToken(v.Err.Error(), c.Key))
			}
		}
	})
	client.SetBaseURL(c.APIHost)
	// Check node type
	c.NodeType = strings.ToLower(c.NodeType)
	switch c.NodeType {
	case "v2ray":
		c.NodeType = "vmess"
	case "http", "socks5", "mieru", "shadowquic", "sudoku", "snell":
	case
		"vmess",
		"trojan",
		"shadowsocks",
		"hysteria",
		"hysteria2",
		"tuic",
		"anytls",
		"mdns",
		"trusttunnel",
		"vless":
	default:
		if GatewayType(c.NodeType) == "" {
			return nil, fmt.Errorf("unsupported Node type: %s", c.NodeType)
		}
		if !secureGatewayPanel(c.APIHost) {
			return nil, errors.New("gateways require an HTTPS panel URL or loopback")
		}
		client.GetClient().CheckRedirect = func(*http.Request, []*http.Request) error {
			return errors.New("use the final HTTPS panel URL for gateway nodes")
		}
	}
	// set params
	client.SetQueryParams(map[string]string{
		"node_type": c.NodeType,
		"node_id":   strconv.Itoa(c.NodeID),
		"token":     c.Key,
	})
	return &Client{
		client:    client,
		Token:     c.Key,
		APIHost:   c.APIHost,
		APISendIP: c.APISendIP,
		NodeType:  c.NodeType,
		NodeId:    c.NodeID,
		UserList:  &UserListBody{},
		AliveMap:  &AliveMap{},
	}, nil
}
