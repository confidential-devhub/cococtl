package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/confidential-devhub/cococtl/pkg/cluster"
	"github.com/confidential-devhub/cococtl/pkg/config"
	"github.com/confidential-devhub/cococtl/pkg/k8s"
	"github.com/confidential-devhub/cococtl/pkg/sidecar/certs"
	"github.com/confidential-devhub/cococtl/pkg/trustee"
	"github.com/spf13/cobra"
)

// stdinReader is the shared reader for all interactive prompts.
// It is a package-level variable so tests can substitute a strings.Reader.
var stdinReader = bufio.NewReader(os.Stdin)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize CoCo configuration and infrastructure",
	Long: `Initialize CoCo configuration file in ~/.kube/coco-config.toml

This command will:
  - Optionally deploy Trustee KBS to your cluster
  - Create configuration file with Trustee URL and other settings
  - Auto-detect RuntimeClass with SNP or TDX support (falls back to kata-cc)
  - Optionally set up sidecar certificates (with --enable-sidecar):
    - Generate Client CA and upload to Trustee KBS
    - Generate client certificate for developer access
    - Save client certificate to ~/.kube/coco-sidecar/
  - Prompt for configuration values including:
    - Trustee server URL (or auto-deploy)
    - Default RuntimeClass (auto-detected, can be overridden)
    - Trustee CA cert location (optional)
    - Kata-agent policy file path (optional)
    - Default init container image (optional)
    - Default init container command (optional)
    - PCCS URL for SGX attestation (optional)
    - Sealed-secret signing key and public-key KBS URI (optional)
    - Container policy URI (optional)
    - Container registry credentials URI (optional)
    - Container registry config URI (optional)`,
	RunE: runInit,
}

func init() {
	rootCmd.AddCommand(initCmd)
	initCmd.Flags().StringP("output", "o", "", "Output path for config file (default: ~/.kube/coco-config.toml)")
	initCmd.Flags().BoolP("interactive", "i", false, "Enable interactive prompts for configuration values")
	initCmd.Flags().Bool("skip-trustee-deploy", false, "Skip Trustee deployment")
	initCmd.Flags().String("trustee-namespace", "", "Namespace for Trustee deployment (default: current namespace)")
	initCmd.Flags().String("trustee-url", "", "Trustee server URL (skip deployment if provided)")
	initCmd.Flags().String("runtime-class", "", "RuntimeClass to use (default: kata-cc)")
	initCmd.Flags().Bool("enable-sidecar", false, "Enable sidecar and generate client CA and client certificates")
	initCmd.Flags().Bool("upload-client-ca", false, "Upload client CA to Trustee KBS")
	initCmd.Flags().String("cert-dir", "", "Default directory to store/load sidecar certificates and keys (default: $HOME/.kube/coco-sidecar)")
	initCmd.Flags().String("trustee-ca-cert", "", "Path to the Trustee CA certificate file")
	initCmd.Flags().String("sealed-secret-key", "", "Path to the P-256 private JWK used to sign sealed secrets")
	initCmd.Flags().String("sealed-secret-kid", "", "KBS URI of the public key used to verify sealed secrets (default: kbs:///default/sealed-signing-key/jwk_public)")
}

func runInit(cmd *cobra.Command, _ []string) error {
	outputPath, _ := cmd.Flags().GetString("output")
	interactive, _ := cmd.Flags().GetBool("interactive")
	skipTrusteeDeploy, _ := cmd.Flags().GetBool("skip-trustee-deploy")
	trusteeNamespace, _ := cmd.Flags().GetString("trustee-namespace")
	trusteeURL, _ := cmd.Flags().GetString("trustee-url")
	runtimeClass, _ := cmd.Flags().GetString("runtime-class")
	enableSidecar, _ := cmd.Flags().GetBool("enable-sidecar")
	uploadClientCA, _ := cmd.Flags().GetBool("upload-client-ca")
	certDir, _ := cmd.Flags().GetString("cert-dir")
	trusteeCACert, _ := cmd.Flags().GetString("trustee-ca-cert")
	sealedSecretKey, _ := cmd.Flags().GetString("sealed-secret-key")
	sealedSecretKID, _ := cmd.Flags().GetString("sealed-secret-kid")

	// Get default config path if not specified
	if outputPath == "" {
		var err error
		outputPath, err = config.GetConfigPath()
		if err != nil {
			return fmt.Errorf("failed to get default config path: %w", err)
		}
	}

	// Check if config already exists
	if _, err := os.Stat(outputPath); err == nil {
		if interactive {
			fmt.Printf("Config file already exists at %s\n", outputPath)
			fmt.Print("Overwrite? (y/N): ")
			response, _ := stdinReader.ReadString('\n')
			response = strings.TrimSpace(strings.ToLower(response))
			if response != "y" && response != "yes" {
				fmt.Println("Aborted.")
				return nil
			}
		}
	}

	cfg := config.DefaultConfig()
	if sealedSecretKey != "" {
		cfg.SealedSecretSigningKey = sealedSecretKey
	}
	if sealedSecretKID != "" {
		cfg.SealedSecretSigningKID = sealedSecretKID
	}

	// If --cert-dir is not provided, use the default directory
	certDir, err := resolveCertDir(certDir)
	if err != nil {
		return fmt.Errorf("failed to get cert directory: %w", err)
	}
	cfg.Sidecar.CertDir = certDir

	if trusteeCACert != "" {
		cfg.TrusteeCACert = trusteeCACert
	}

	// Handle Trustee setup
	trusteeDeployed, actualNamespace, err := handleTrusteeSetup(cmd, cfg, interactive, skipTrusteeDeploy, trusteeNamespace, trusteeURL)
	if err != nil {
		return err
	}

	// Determine namespace for sidecar certificate upload
	// Use the actual namespace where Trustee was deployed
	sidecarNamespace := actualNamespace
	if sidecarNamespace == "" {
		// If Trustee wasn't deployed (user provided URL), use the flag value or default
		sidecarNamespace = trusteeNamespace
		if sidecarNamespace == "" {
			sidecarNamespace = "default"
		}
	}

	// Handle sidecar certificate setup if enabled
	if enableSidecar {
		if err := handleSidecarCertSetup(cmd.Context(), cfg, sidecarNamespace, uploadClientCA); err != nil {
			return err
		}
	}

	handleRuntimeClassSetup(cmd, cfg, runtimeClass, interactive)

	// Continue with other configuration prompts if interactive
	if interactive {
		// Only ask for CA cert if user provided their own Trustee URL
		if !trusteeDeployed {
			cfg.TrusteeCACert = promptString("Trustee CA cert location (optional)", cfg.TrusteeCACert)
		}
		cfg.KataAgentPolicy = promptString("Kata-agent policy file path (optional)", cfg.KataAgentPolicy)
		cfg.InitContainerImage = promptString("Default init container image (optional)", cfg.InitContainerImage)
		cfg.InitContainerCmd = promptString("Default init container command (optional)", cfg.InitContainerCmd)
		cfg.PCCSURL = promptString("PCCS URL for SGX attestation (optional)", cfg.PCCSURL)
		cfg.SealedSecretSigningKey = promptString("Sealed-secret private JWK path (optional)", cfg.SealedSecretSigningKey)
		cfg.SealedSecretSigningKID = promptString("Sealed-secret public key KBS URI", cfg.SealedSecretSigningKID)
		cfg.ContainerPolicyURI = promptString("Container policy URI (optional)", cfg.ContainerPolicyURI)
		cfg.RegistryCredURI = promptString("Container registry credentials URI (optional)", cfg.RegistryCredURI)
		cfg.RegistryConfigURI = promptString("Container registry config URI (optional)", cfg.RegistryConfigURI)
	}

	// Validate config
	if err := cfg.Validate(); err != nil {
		if !interactive && skipTrusteeDeploy && trusteeURL == "" {
			fmt.Printf("Warning: %v\n", err)
			fmt.Println("Config file created but needs to be edited before use")
		} else if !interactive {
			fmt.Printf("Warning: %v\n", err)
		} else {
			return fmt.Errorf("invalid configuration: %w", err)
		}
	}

	// Save config
	if err := cfg.Save(outputPath); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	fmt.Printf("\nConfiguration saved to: %s\n", outputPath)
	return nil
}

func promptString(prompt, defaultValue string) string {
	if defaultValue != "" {
		fmt.Printf("%s [%s]: ", prompt, defaultValue)
	} else {
		fmt.Printf("%s: ", prompt)
	}

	input, _ := stdinReader.ReadString('\n')
	input = strings.TrimSpace(input)

	// Return user input if non-empty, even when ReadString returns EOF
	// alongside the final line (no trailing newline in the stream).
	if input != "" {
		return input
	}
	return defaultValue
}

// resolveCertDir returns the directory to use for sidecar certs: the given path if non-empty, otherwise the default.
func resolveCertDir(certDir string) (string, error) {
	if certDir != "" {
		return certDir, nil
	}

	certDir = config.GetDefaultCertDir()
	if certDir == "" {
		return "", fmt.Errorf("failed to get default cert directory")
	}
	return certDir, nil
}

func handleTrusteeSetup(cmd *cobra.Command, cfg *config.CocoConfig, interactive, skipDeploy bool, namespace, url string) (bool, string, error) {
	// If URL provided via flag, use it and skip deployment
	if url != "" {
		cfg.TrusteeServer = url
		if interactive {
			fmt.Printf("Using provided Trustee URL: %s\n", url)
		}
		return false, "", nil
	}

	// Interactive mode
	if interactive {
		fmt.Println("Initializing CoCo configuration...")
		fmt.Println()

		// Prompt for Trustee URL
		url := promptString("Trustee server URL (leave empty to deploy)", "")
		if url != "" {
			cfg.TrusteeServer = url
			return false, "", nil
		}

		// If empty, auto-deploy
		// Prompt for namespace if not provided
		if namespace == "" {
			namespace = promptString("Trustee namespace (press Enter for current)", "")
		}
	} else {
		// Non-interactive mode
		if skipDeploy {
			fmt.Println("Skipping Trustee deployment")
			fmt.Println("Warning: You must set trustee_server in the config file before use")
			return false, "", nil
		}

		fmt.Println("Deploying Trustee KBS...")
	}

	// Get current namespace if not specified
	if namespace == "" {
		var err error
		namespace, err = k8s.GetCurrentNamespace()
		if err != nil {
			return false, "", err
		}
	}

	// Create Kubernetes client for trustee operations
	client, clientErr := k8s.NewClient(k8s.ClientOptions{})
	if clientErr != nil {
		return false, "", fmt.Errorf("failed to create Kubernetes client: %w", clientErr)
	}

	// Detect kubectl availability and enhance context
	ctx := detectKubectl(cmd.Context())

	// Check if Trustee is already deployed
	deployed, err := trustee.IsDeployed(ctx, client.Clientset, namespace)
	if err != nil {
		return false, "", fmt.Errorf("failed to check Trustee deployment: %w", err)
	}

	if deployed {
		fmt.Printf("Trustee already deployed in namespace '%s'\n", namespace)
		cfg.TrusteeServer = trustee.GetServiceURL(namespace, "trustee-kbs")
		return true, namespace, nil
	}

	// Deploy Trustee
	fmt.Printf("Deploying Trustee to namespace '%s'...\n", namespace)

	// Check kubectl availability before deployment (kubectl is required for trustee.Deploy)
	if err := requireKubectl(ctx, "init"); err != nil {
		return false, "", err
	}

	kbsImage := cfg.KBSImage
	if kbsImage == "" {
		kbsImage = config.DefaultKBSImage
	}

	trusteeCfg := &trustee.Config{
		Namespace:   namespace,
		ServiceName: "trustee-kbs",
		KBSImage:    kbsImage,
		PCCSURL:     cfg.PCCSURL,
		RESTConfig:  client.Config,
		AuthDir:     cfg.KBSAuthDir, // may be empty or ~ prefix; Deploy resolves it
	}

	if err := trustee.Deploy(ctx, client.Clientset, trusteeCfg); err != nil {
		return false, "", fmt.Errorf("failed to deploy Trustee: %w", err)
	}

	// Deploy wrote the resolved path back to trusteeCfg.AuthDir; persist it.
	cfg.KBSAuthDir = trusteeCfg.AuthDir
	cfg.TrusteeServer = trustee.GetServiceURL(namespace, "trustee-kbs")
	fmt.Printf("Trustee deployed successfully\n")
	fmt.Printf("Trustee URL: %s\n", cfg.TrusteeServer)

	return true, namespace, nil
}

// handleSidecarCertSetup generates and uploads sidecar certificates.
// It creates a Client CA, generates a client certificate for the developer,
// uploads the Client CA to Trustee KBS, and saves both the CA and client certificate locally.
// The CA is needed during 'apply' to sign per-app server certificates.
// The trusteeNamespace parameter specifies where the Trustee KBS pod is deployed.
func handleSidecarCertSetup(ctx context.Context, cfg *config.CocoConfig, trusteeNamespace string, uploadClientCA bool) error {
	fmt.Println("\nSetting up sidecar certificates...")

	// Generate Client CA
	fmt.Println("  - Generating Client CA...")
	clientCA, err := certs.GenerateCA("CoCo Sidecar Client CA")
	if err != nil {
		return fmt.Errorf("failed to generate client CA: %w", err)
	}

	// Generate client certificate for developer
	fmt.Println("  - Generating client certificate...")
	clientCert, err := certs.GenerateClientCert(clientCA.CertPEM, clientCA.KeyPEM, "developer")
	if err != nil {
		return fmt.Errorf("failed to generate client certificate: %w", err)
	}

	var clientCAPath string
	if cfg.TrusteeServer != "" && uploadClientCA {
		sidecarK8sClient, sidecarClientErr := k8s.NewClient(k8s.ClientOptions{})
		if sidecarClientErr != nil {
			return fmt.Errorf("failed to create Kubernetes client for sidecar cert setup: %w", sidecarClientErr)
		}

		// Upload Client CA to Trustee KBS via port-forward.
		// Note: We always use "default" namespace in the KBS path for consistency,
		// regardless of where Trustee is deployed. This ensures all apps reference
		// the same client CA location.
		const kbsResourceNamespace = "default"
		fmt.Printf("  - Uploading Client CA to Trustee KBS (Trustee namespace: %s, resource path: default)...\n", trusteeNamespace)
		clientCAPath = kbsResourceNamespace + "/sidecar-tls/client-ca"
		kbsClient, stopForward, err := trustee.NewClientWithPortForward(ctx, sidecarK8sClient.Config, sidecarK8sClient.Clientset, trusteeNamespace, cfg.KBSAuthDir)
		if err != nil {
			return fmt.Errorf("failed to connect to KBS: %w", err)
		}
		defer stopForward()
		if err := trustee.UploadResource(ctx, kbsClient, clientCAPath, clientCA.CertPEM); err != nil {
			return fmt.Errorf("failed to upload client CA to KBS: %w", err)
		}
	} else {
		if cfg.TrusteeServer == "" {
			fmt.Println("  - Skipping Client CA upload (Trustee server URL not provided)")
		}

		if !uploadClientCA {
			fmt.Println("  - Skipping Client CA upload (--upload-client-ca flag not set)")
		}
	}

	certDir := cfg.Sidecar.CertDir
	fmt.Printf("  - Saving certificates to %s...\n", certDir)

	// Save Client CA (needed to sign server certificates during apply)
	if err := clientCA.SaveToFile(certDir, "ca"); err != nil {
		return fmt.Errorf("failed to save client CA: %w", err)
	}

	// Save client certificate (for developer to access sidecars)
	if err := clientCert.SaveToFile(certDir, "client"); err != nil {
		return fmt.Errorf("failed to save client certificate: %w", err)
	}

	// Export client cert to PKCS#12 for mTLS client use
	clientCertPath := filepath.Join(certDir, "client-cert.pem")
	clientKeyPath := filepath.Join(certDir, "client-key.pem")
	clientP12Path := filepath.Join(certDir, "client.p12")
	if err := certs.SaveToPKCS12(clientCertPath, clientKeyPath, clientP12Path, "coco mTLS client", ""); err != nil {
		if errors.Is(err, certs.ErrOpenSSLNotFound) {
			fmt.Println("Warning: openssl not found in PATH; cannot create PKCS#12 bundle")
			fmt.Println("Install openssl to create a client.p12 bundle for mTLS client access")
			fmt.Println("and then run:")
			fmt.Println("'openssl pkcs12 -export")
			fmt.Printf(" -inkey %s/client-key.pem\n", clientKeyPath)
			fmt.Printf("-in %s/client-cert.pem\n", clientCertPath)
			fmt.Printf("-out %s/client.p12\n", clientP12Path)
			fmt.Printf("-name 'coco mTLS client'\n")
			fmt.Printf("-passout pass:<password or empty string>'\n")
		} else {
			return fmt.Errorf("failed to create client.p12: %w", err)
		}
	}

	fmt.Println("\nSidecar certificates configured successfully!")
	if clientCAPath != "" {
		fmt.Printf("  - Client CA uploaded to: kbs:///%s\n", clientCAPath)
	}
	fmt.Printf("  - Client CA saved to: %s/ca-cert.pem (for signing server certs)\n", certDir)
	fmt.Printf("  - Client certificate saved to: %s/client-cert.pem\n", certDir)
	fmt.Printf("  - Client key saved to: %s/client-key.pem\n", certDir)
	fmt.Printf("  - Client PKCS#12 bundle saved to: %s/client.p12 (coco mTLS client)\n", certDir)

	return nil
}

func handleRuntimeClassSetup(cmd *cobra.Command, cfg *config.CocoConfig, runtimeClass string, interactive bool) {
	// Set runtime class from flag if provided, otherwise auto-detect
	if runtimeClass != "" {
		cfg.RuntimeClass = runtimeClass
	} else {
		// Auto-detect RuntimeClass with SNP or TDX support
		// Create Kubernetes client for runtime class detection
		client, err := k8s.NewClient(k8s.ClientOptions{})
		if err != nil {
			// Log warning but don't fail - use default runtime class
			fmt.Printf("Warning: unable to create Kubernetes client: %v\n", err)
			cfg.RuntimeClass = config.DefaultRuntimeClass
		} else {
			ctx := cmd.Context()
			cfg.RuntimeClass = cluster.DetectRuntimeClass(ctx, client.Clientset, config.DefaultRuntimeClass)
		}
	}
	if interactive {
		cfg.RuntimeClass = promptString("Default RuntimeClass", cfg.RuntimeClass)
	}

	fmt.Println()
	fmt.Printf("Using RuntimeClass: %s\n", cfg.RuntimeClass)
}
