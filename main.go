// The AuthProxy Terraform provider. See README.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/provider"
)

// version is set at release time (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	debug := flag.Bool("debug", false, "run with support for debuggers like delve")
	printVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *printVersion {
		fmt.Println(version)
		return
	}
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/getauthproxy/authproxy",
		Debug:   *debug,
	})
	if err != nil {
		log.Fatal(err.Error())
	}
}
