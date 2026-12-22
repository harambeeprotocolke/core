package network

import (
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// UPnP device types (Internet Gateway Device v1/v2).
const (
	upnpDeviceURN = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
	upnpWANURN    = "urn:schemas-upnp-org:service:WANIPConnection:1"
	upnpWANv2URN  = "urn:schemas-upnp-org:service:WANIPConnection:2"
	upnpDescURL   = "/rootDesc.xml"
)

// UPnPClient discovers and controls a UPnP-compatible NAT router
// to automatically forward ports for a Harambee node.
type UPnPClient struct {
	// controlURL is the SOAP control endpoint for WAN IP Connection.
	controlURL string
	// serviceType is the UPnP service type (WANIPConnection:1 or :2).
	serviceType string
	// localIP is the local IP of this machine on the LAN.
	localIP string
}

// UPnPDiscover finds the first UPnP-compatible router on the LAN and
// returns a client ready to forward ports. Returns an error if no router
// is found within the timeout.
//
// Usage:
//
//	client, err := UPnPDiscover(3 * time.Second)
//	if err != nil {
//	    log.Printf("no UPnP router found: %v", err)
//	} else {
//	    externalPort, err := client.Forward(8080, "Harambee Node")
//	}
func UPnPDiscover(timeout time.Duration) (*UPnPClient, error) {
	// M-SEARCH for UPnP devices (SSDP).
	search := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 3\r\n" +
		"ST: " + upnpDeviceURN + "\r\n" +
		"\r\n"

	addr, err := net.ResolveUDPAddr("udp4", "239.255.255.250:1900")
	if err != nil {
		return nil, fmt.Errorf("upnp: resolve: %w", err)
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 0})
	if err != nil {
		return nil, fmt.Errorf("upnp: listen: %w", err)
	}
	defer conn.Close()

	// The source address of this UDP socket is THIS machine's LAN IP on the
	// interface that reaches the router — the NewInternalClient the router
	// must forward to. (Not the router's own IP, which would forward the
	// port straight back to the router.)
	localIP := ""
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		localIP = la.IP.String()
	}

	conn.SetDeadline(time.Now().Add(timeout))
	_, err = conn.WriteToUDP([]byte(search), addr)
	if err != nil {
		return nil, fmt.Errorf("upnp: send m-search: %w", err)
	}

	// Read responses and look for a UPnP router.
	buf := make([]byte, 4096)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return nil, fmt.Errorf("upnp: no router found within %s", timeout)
		}
		resp := string(buf[:n])
		if strings.Contains(resp, upnpDescURL) || strings.Contains(resp, "InternetGatewayDevice") {
			// Found a router — extract the description URL.
			location := extractHeader(resp, "LOCATION")
			if location == "" {
				continue
			}
			return parseUPnPDescription(location, localIP)
		}
		_ = raddr
	}
}

// Forward creates a port mapping on the router: externalPort → localPort.
// The description is a human-readable label (e.g. "Harambee Node").
// Returns the external port (may differ if the router chose another).
func (c *UPnPClient) Forward(localPort int, description string) (int, error) {
	if c.controlURL == "" {
		return 0, fmt.Errorf("upnp: no control URL (discovery failed?)")
	}

	// SOAP AddPortMapping request.
	body := fmt.Sprintf(`<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
            s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:AddPortMapping xmlns:u="%s">
      <NewRemoteHost></NewRemoteHost>
      <NewExternalPort>%d</NewExternalPort>
      <NewProtocol>TCP</NewProtocol>
      <NewInternalPort>%d</NewInternalPort>
      <NewInternalClient>%s</NewInternalClient>
      <NewEnabled>1</NewEnabled>
      <NewPortMappingDescription>%s</NewPortMappingDescription>
      <NewLeaseDuration>86400</NewLeaseDuration>
    </u:AddPortMapping>
  </s:Body>
</s:Envelope>`, c.serviceType, localPort, localPort, c.localIP, description)

	req, err := http.NewRequest("POST", c.controlURL, strings.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("upnp: create request: %w", err)
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", fmt.Sprintf("%s#AddPortMapping", c.serviceType))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("upnp: add port mapping: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("upnp: add port mapping returned %d", resp.StatusCode)
	}
	return localPort, nil
}

// GetExternalIPAddress asks the router for its WAN-side IP (UPnP
// GetExternalIPAddress). This is the datum that distinguishes "my router
// holds the public IP" from "my ISP's carrier gateway holds it" (CGNAT):
// a private or RFC 6598 WAN address with a different STUN mapping means
// inbound connections can never reach this LAN.
func (c *UPnPClient) GetExternalIPAddress() (string, error) {
	if c.controlURL == "" {
		return "", fmt.Errorf("upnp: no control URL (discovery failed?)")
	}
	body := fmt.Sprintf(`<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
            s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:GetExternalIPAddress xmlns:u="%s"/>
  </s:Body>
</s:Envelope>`, c.serviceType)
	req, err := http.NewRequest("POST", c.controlURL, strings.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("upnp: create request: %w", err)
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", fmt.Sprintf("%s#GetExternalIPAddress", c.serviceType))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("upnp: get external ip: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("upnp: get external ip returned %d", resp.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return "", fmt.Errorf("upnp: read response: %w", err)
	}
	// Extract NewExternalIPAddress from the SOAP response.
	const tag = "NewExternalIPAddress"
	start := strings.Index(string(payload), "<"+tag+">")
	if start < 0 {
		return "", fmt.Errorf("upnp: no external IP in response")
	}
	start += len(tag) + 2
	end := strings.Index(string(payload[start:]), "</"+tag+">")
	if end < 0 {
		return "", fmt.Errorf("upnp: malformed external IP response")
	}
	return strings.TrimSpace(string(payload[start : start+end])), nil
}

// RemoveMapping removes a previously created port mapping.
func (c *UPnPClient) RemoveMapping(externalPort int) error {
	body := fmt.Sprintf(`<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
            s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:DeletePortMapping xmlns:u="%s">
      <NewRemoteHost></NewRemoteHost>
      <NewExternalPort>%d</NewExternalPort>
      <NewProtocol>TCP</NewProtocol>
    </u:DeletePortMapping>
  </s:Body>
</s:Envelope>`, c.serviceType, externalPort)

	req, err := http.NewRequest("POST", c.controlURL, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", fmt.Sprintf("%s#DeletePortMapping", c.serviceType))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("upnp: remove port mapping returned %d", resp.StatusCode)
	}
	return nil
}

// parseUPnPDescription fetches the router's XML description and extracts
// the WAN IP Connection control URL. localIP is THIS machine's LAN IP —
// the NewInternalClient for the port mapping.
func parseUPnPDescription(location, localIP string) (*UPnPClient, error) {
	resp, err := http.Get(location)
	if err != nil {
		return nil, fmt.Errorf("upnp: fetch description: %w", err)
	}
	defer resp.Body.Close()

	var desc struct {
		Device struct {
			ServiceList struct {
				Service []struct {
					ServiceType string `xml:"serviceType"`
					ControlURL  string `xml:"controlURL"`
				} `xml:"service"`
			} `xml:"serviceList"`
		} `xml:"device"`
	}
	if err := xml.NewDecoder(resp.Body).Decode(&desc); err != nil {
		return nil, fmt.Errorf("upnp: parse description: %w", err)
	}

	// Find the WAN IP Connection service.
	for _, svc := range desc.Device.ServiceList.Service {
		if strings.Contains(svc.ServiceType, "WANIPConnection") {
			controlURL := svc.ControlURL
			if !strings.HasPrefix(controlURL, "http") {
				// Relative URL — resolve against the description location.
				controlURL = location[:strings.LastIndex(location, "/")] + controlURL
			}
			return &UPnPClient{
				controlURL:  controlURL,
				serviceType: svc.ServiceType,
				localIP:     localIP,
			}, nil
		}
	}
	return nil, fmt.Errorf("upnp: no WAN IP Connection service found")
}

// extractHeader parses HTTP headers from a raw response string.
func extractHeader(raw, name string) string {
	for _, line := range strings.Split(raw, "\r\n") {
		if strings.HasPrefix(strings.ToUpper(line), strings.ToUpper(name)+":") {
			return strings.TrimSpace(line[len(name)+1:])
		}
	}
	return ""
}
