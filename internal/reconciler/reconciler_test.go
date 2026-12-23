package reconciler_test

import (
	"bytes"
	"context"
	"errors"
	"io"

	"code.cloudfoundry.org/k8s-policy-agent/internal/cni"
	agentconfig "code.cloudfoundry.org/k8s-policy-agent/internal/config"
	"code.cloudfoundry.org/k8s-policy-agent/internal/reconciler"

	"code.cloudfoundry.org/lager/v3"
	policy "code.cloudfoundry.org/policy_client"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	ciliumapi "github.com/cilium/cilium/pkg/policy/api"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	. "github.com/onsi/gomega/gstruct"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
)

func init() {
	utilruntime.Must(ciliumv2.AddToScheme(scheme.Scheme))
}

var _ = Describe("Reconciler", func() {
	var (
		logger     lager.Logger
		config     *agentconfig.Config
		fakeClient ctrlclient.Client
		translator cni.Translator
	)

	BeforeEach(func() {
		logger = lager.NewLogger("reconciler-test")
		logger.RegisterSink(lager.NewWriterSink(io.Discard, lager.DEBUG))

		config = &agentconfig.Config{
			Namespace: "default",
		}

		fakeClient = fake.NewFakeClient()
		translator = cni.NewTranslator("cilium", config.Namespace)
	})

	Describe("New", func() {
		It("creates a Reconciler instance", func() {
			reconciler := reconciler.New(fakeClient, translator, config, logger)
			Expect(reconciler).NotTo(BeNil())
		})
	})

	Describe("Reconcile", func() {
		It("removes obsolete security groups and C2C policies", func() {
			fakeClient = fake.NewFakeClient(
				&ciliumv2.CiliumNetworkPolicy{
					Name:      "old-asg",
					Namespace: config.Namespace,
					Labels: map[string]string{
						"app":       "policy-agent",
						"rule-name": "old-asg",
					},
				},
				&ciliumv2.CiliumNetworkPolicy{
					Name:      "c2c-old-app-guid",
					Namespace: config.Namespace,
					Labels: map[string]string{
						"app":       "policy-agent",
						"rule-name": "c2c-old-app-guid",
					},
				},
				&networkingv1.NetworkPolicy{
					Name:      "c2c-old-app-guid",
					Namespace: config.Namespace,
					Labels:    map[string]string{"app": "policy-agent"},
				},
			)
			reconciler := reconciler.New(fakeClient, translator, config, logger)

			Expect(reconciler.Reconcile(nil, nil)).To(BeNil())

			policies := ciliumv2.CiliumNetworkPolicyList{}
			Expect(fakeClient.List(context.Background(), &policies, ctrlclient.InNamespace(config.Namespace))).To(Succeed())
			Expect(policies.Items).To(HaveLen(0))

			netpols := networkingv1.NetworkPolicyList{}
			Expect(fakeClient.List(context.Background(), &netpols, ctrlclient.InNamespace(config.Namespace))).To(Succeed())
			Expect(netpols.Items).To(HaveLen(0))
		})

		It("does not touch policies it does not own", func() {
			fakeClient = fake.NewFakeClient(
				&networkingv1.NetworkPolicy{
					Name: "cf-apps-egress", Namespace: config.Namespace,
				},
				&networkingv1.NetworkPolicy{
					Name: "c2c-other-app", Namespace: "other-namespace",
					Labels: map[string]string{"app": "policy-agent"},
				},
			)
			reconciler := reconciler.New(fakeClient, translator, config, logger)

			Expect(reconciler.Reconcile(nil, nil)).To(Succeed())

			netpols := networkingv1.NetworkPolicyList{}
			Expect(fakeClient.List(context.Background(), &netpols)).To(Succeed())
			Expect(netpols.Items).To(HaveLen(2))
		})

		It("removes obsolete security groups even when C2C policies fail", func() {
			fakeClient = interceptor.NewClient(
				fake.NewFakeClient(&ciliumv2.CiliumNetworkPolicy{
					Name: "old-asg", Namespace: config.Namespace,
					Labels: map[string]string{"app": "policy-agent"},
				}),
				interceptor.Funcs{
					Create: func(ctx context.Context, c ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
						if _, ok := obj.(*networkingv1.NetworkPolicy); ok {
							return errors.New("rejected")
						}
						return c.Create(ctx, obj, opts...)
					},
				},
			)
			reconciler := reconciler.New(fakeClient, translator, config, logger)

			Expect(reconciler.Reconcile(nil, []*policy.Policy{
				{
					Source:      policy.Source{ID: "app-guid-1"},
					Destination: policy.Destination{ID: "app-guid-2", Protocol: "tcp", Ports: policy.Ports{Start: 8080, End: 8080}},
				},
			})).To(MatchError(ContainSubstring("rejected")))

			cnps := ciliumv2.CiliumNetworkPolicyList{}
			Expect(fakeClient.List(context.Background(), &cnps)).To(Succeed())
			Expect(cnps.Items).To(BeEmpty())
		})

		It("replaces CNI-specific C2C policies of older versions with NetworkPolicies", func() {
			fakeClient = fake.NewFakeClient(&ciliumv2.CiliumNetworkPolicy{
				Name:      "c2c-app-guid-1",
				Namespace: config.Namespace,
				Labels:    map[string]string{"app": "policy-agent"},
			})
			reconciler := reconciler.New(fakeClient, translator, config, logger)

			Expect(reconciler.Reconcile(nil, []*policy.Policy{
				{
					Source: policy.Source{ID: "app-guid-1"},
					Destination: policy.Destination{
						ID:       "app-guid-2",
						Protocol: "tcp",
						Ports:    policy.Ports{Start: 8080, End: 8080},
					},
				},
			})).To(Succeed())

			cnps := ciliumv2.CiliumNetworkPolicyList{}
			Expect(fakeClient.List(context.Background(), &cnps, ctrlclient.InNamespace(config.Namespace))).To(Succeed())
			Expect(cnps.Items).To(BeEmpty())

			netpol := &networkingv1.NetworkPolicy{}
			Expect(fakeClient.Get(context.Background(), ctrlclient.ObjectKey{Namespace: config.Namespace, Name: "c2c-app-guid-1"}, netpol)).To(Succeed())
		})

		It("skips an untranslatable ASG without blocking the removal of obsolete ones", func() {
			fakeClient = fake.NewFakeClient(&ciliumv2.CiliumNetworkPolicy{
				Name:      "old-asg",
				Namespace: config.Namespace,
				Labels:    map[string]string{"app": "policy-agent"},
			})
			reconciler := reconciler.New(fakeClient, translator, config, logger)

			Expect(reconciler.Reconcile([]policy.SecurityGroup{
				{
					Guid: "tcp",
					Name: "tcp",
					Rules: []policy.SecurityGroupRule{
						{
							Destination: "1.1.1.1/32",
							Protocol:    "tcp",
							Ports:       "80,443",
						},
					},
				}}, []*policy.Policy{})).To(Succeed())

			policies := ciliumv2.CiliumNetworkPolicyList{}
			Expect(fakeClient.List(context.Background(), &policies, ctrlclient.InNamespace(config.Namespace))).To(Succeed())
			Expect(policies.Items).To(BeEmpty())
		})

		It("creates new security groups and C2C policies", func() {
			reconciler := reconciler.New(fakeClient, translator, config, logger)
			Expect(reconciler.Reconcile([]policy.SecurityGroup{
				{
					Guid: "tcp",
					Name: "tcp",
					Rules: []policy.SecurityGroupRule{
						{
							Destination: "1.1.1.1/32",
							Protocol:    "tcp",
							Ports:       "80,443",
						},
					},
					StagingDefault: true,
				},
				{
					Guid: "udp",
					Name: "udp",
					Rules: []policy.SecurityGroupRule{
						{
							Destination: "2.2.2.2/16",
							Protocol:    "udp",
							Ports:       "80",
						},
					},
					StagingDefault: true,
				},
				{
					Guid: "icmp",
					Name: "icmp",
					Rules: []policy.SecurityGroupRule{
						{
							Destination: "3.3.3.3",
							Protocol:    "icmp",
							Ports:       "80,443",
						},
					},
					StagingDefault: true,
				},
				{
					Guid: "any",
					Name: "any",
					Rules: []policy.SecurityGroupRule{
						{
							Destination: "2.2.2.2",
							Ports:       "443",
						},
					},
					StagingDefault: true,
				},
			}, []*policy.Policy{
				{
					Source: policy.Source{ID: "app-guid-1"},
					Destination: policy.Destination{
						ID:       "app-guid-2",
						Protocol: "tcp",
						Ports:    policy.Ports{Start: 8080, End: 8080},
					},
				},
				{
					Source: policy.Source{ID: "app-guid-3"},
					Destination: policy.Destination{
						ID:       "app-guid-4",
						Protocol: "udp",
						Ports:    policy.Ports{Start: 5353, End: 5353},
					},
				},
			})).To(BeNil())

			policies := ciliumv2.CiliumNetworkPolicyList{}
			Expect(fakeClient.List(context.Background(), &policies, ctrlclient.InNamespace(config.Namespace))).To(Succeed())
			Expect(policies.Items).To(HaveLen(4))

			Expect(policies.Items).To(ContainElements(
				MatchFields(IgnoreExtras, Fields{
					"ObjectMeta": MatchFields(IgnoreExtras, Fields{
						"Name":      Equal("tcp"),
						"Namespace": Equal(config.Namespace),
						"Labels": MatchKeys(IgnoreExtras, Keys{
							"app":       Equal("policy-agent"),
							"rule-name": Equal("tcp"),
						}),
					}),
				}),
				MatchFields(IgnoreExtras, Fields{
					"ObjectMeta": MatchFields(IgnoreExtras, Fields{
						"Name":      Equal("udp"),
						"Namespace": Equal(config.Namespace),
						"Labels": MatchKeys(IgnoreExtras, Keys{
							"app":       Equal("policy-agent"),
							"rule-name": Equal("udp"),
						}),
					}),
				}),
				MatchFields(IgnoreExtras, Fields{
					"ObjectMeta": MatchFields(IgnoreExtras, Fields{
						"Name":      Equal("icmp"),
						"Namespace": Equal(config.Namespace),
						"Labels": MatchKeys(IgnoreExtras, Keys{
							"app":       Equal("policy-agent"),
							"rule-name": Equal("icmp"),
						}),
					}),
				}),
				MatchFields(IgnoreExtras, Fields{
					"ObjectMeta": MatchFields(IgnoreExtras, Fields{
						"Name":      Equal("any"),
						"Namespace": Equal(config.Namespace),
						"Labels": MatchKeys(IgnoreExtras, Keys{
							"app":       Equal("policy-agent"),
							"rule-name": Equal("any"),
						}),
					}),
				}),
			))

			netpols := networkingv1.NetworkPolicyList{}
			Expect(fakeClient.List(context.Background(), &netpols, ctrlclient.InNamespace(config.Namespace))).To(Succeed())
			Expect(netpols.Items).To(ConsistOf(
				MatchFields(IgnoreExtras, Fields{
					"ObjectMeta": MatchFields(IgnoreExtras, Fields{
						"Name":   Equal("c2c-app-guid-1"),
						"Labels": Equal(map[string]string{"app": "policy-agent"}),
					}),
				}),
				MatchFields(IgnoreExtras, Fields{
					"ObjectMeta": MatchFields(IgnoreExtras, Fields{
						"Name":   Equal("c2c-app-guid-3"),
						"Labels": Equal(map[string]string{"app": "policy-agent"}),
					}),
				}),
			))
		})

		It("updates existing security groups and C2C policies", func() {
			asgPolicy := &ciliumv2.CiliumNetworkPolicy{
				Name:      "tcp",
				Namespace: config.Namespace,
				Labels: map[string]string{
					"app":       "policy-agent",
					"rule-name": "tcp",
				},
				Specs: ciliumapi.Rules{
					&ciliumapi.Rule{
						Egress: []ciliumapi.EgressRule{
							{
								ToCIDR: ciliumapi.CIDRSlice{
									ciliumapi.CIDR("2.2.2.2"),
								},
								ToPorts: ciliumapi.PortRules{
									{
										Ports: []ciliumapi.PortProtocol{
											{
												Port:     "8080",
												Protocol: ciliumapi.ProtoTCP,
											},
										},
									},
								},
							},
						},
					},
				},
			}
			c2cPolicy := &networkingv1.NetworkPolicy{
				Name:      "c2c-app-guid-1",
				Namespace: config.Namespace,
				Labels:    map[string]string{"app": "policy-agent"},
				Spec: networkingv1.NetworkPolicySpec{
					Egress: []networkingv1.NetworkPolicyEgressRule{
						{Ports: []networkingv1.NetworkPolicyPort{{Port: new(intstr.FromInt32(9000))}}},
					},
				},
			}
			fakeClient = fake.NewFakeClient(asgPolicy, c2cPolicy)

			reconciler := reconciler.New(fakeClient, translator, config, logger)
			Expect(reconciler.Reconcile([]policy.SecurityGroup{
				{
					Guid:           "tcp",
					Name:           "tcp",
					StagingDefault: true,
					Rules: []policy.SecurityGroupRule{
						{
							Destination: "1.1.1.1/32",
							Protocol:    "tcp",
							Ports:       "80",
						},
					},
				},
			}, []*policy.Policy{
				{
					Source: policy.Source{ID: "app-guid-1"},
					Destination: policy.Destination{
						ID:       "app-guid-2",
						Protocol: "tcp",
						Ports:    policy.Ports{Start: 8080, End: 8080},
					},
				},
			})).To(Succeed())

			Expect(fakeClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(asgPolicy), asgPolicy)).To(Succeed())
			Expect(asgPolicy.ObjectMeta.Name).To(Equal("tcp"))
			Expect(asgPolicy.Specs).To(HaveLen(1))
			Expect(asgPolicy.Specs[0].Egress).To(HaveLen(1))
			Expect(asgPolicy.Specs[0].Egress[0].ToCIDR).To(ConsistOf(ciliumapi.CIDR("1.1.1.1/32")))
			Expect(asgPolicy.Specs[0].Egress[0].ToPorts).To(ConsistOf(ciliumapi.PortRule{
				Ports: []ciliumapi.PortProtocol{
					{
						Port:     "80",
						EndPort:  80,
						Protocol: ciliumapi.ProtoTCP,
					},
				},
			}))

			Expect(fakeClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(c2cPolicy), c2cPolicy)).To(Succeed())
			Expect(c2cPolicy.Spec.Egress).To(HaveLen(1))
			Expect(c2cPolicy.Spec.Egress[0].Ports).To(ConsistOf(networkingv1.NetworkPolicyPort{
				Protocol: ptr.To(corev1.ProtocolTCP),
				Port:     new(intstr.FromInt32(8080)),
				EndPort:  new(int32(8080)),
			}))
		})

		It("skips update of unchanged security groups", func() {
			asg := []policy.SecurityGroup{
				{
					Guid:           "tcp",
					Name:           "tcp",
					StagingDefault: true,
					Rules: []policy.SecurityGroupRule{
						{
							Destination: "4.4.4.4/32",
							Protocol:    "tcp",
							Ports:       "8082",
						},
					},
				},
			}
			ciliumPolicy := &ciliumv2.CiliumNetworkPolicy{
				Name:      "tcp",
				Namespace: config.Namespace,
				Labels: map[string]string{
					"app":       "policy-agent",
					"rule-name": "tcp",
				},
				Specs: ciliumapi.Rules{
					&ciliumapi.Rule{
						EndpointSelector: ciliumapi.EndpointSelector{
							LabelSelector: &slimv1.LabelSelector{
								MatchExpressions: []slimv1.LabelSelectorRequirement{
									{
										Key:      "cloudfoundry.org/source-type",
										Operator: slimv1.LabelSelectorOpIn,
										Values:   []string{"STG"},
									},
								},
							},
						},
						Egress: []ciliumapi.EgressRule{
							{
								ToCIDR: ciliumapi.CIDRSlice{
									ciliumapi.CIDR("4.4.4.4/32"),
								},
								ToPorts: ciliumapi.PortRules{
									{
										Ports: []ciliumapi.PortProtocol{
											{
												Port:     "8082",
												EndPort:  8082,
												Protocol: ciliumapi.ProtoTCP,
											},
										},
									},
								},
							},
						},
					},
				},
			}

			logger = lager.NewLogger("reconciler-test")
			var logBuffer bytes.Buffer
			logger.RegisterSink(lager.NewWriterSink(&logBuffer, lager.DEBUG))

			fakeClient = fake.NewFakeClient(ciliumPolicy)
			reconciler := reconciler.New(fakeClient, translator, config, logger)
			Expect(reconciler.Reconcile(asg, []*policy.Policy{})).To(Succeed())

			logs := logBuffer.String()
			Expect(logs).To(ContainSubstring("unchanged"))
		})

		It("skips update of unchanged C2C policies", func() {
			reconciler := reconciler.New(fakeClient, translator, config, logger)
			policies := []*policy.Policy{
				{
					Source:      policy.Source{ID: "app-guid-1"},
					Destination: policy.Destination{ID: "app-guid-2", Protocol: "tcp", Ports: policy.Ports{Start: 8080, End: 8080}},
				},
				{
					Source:      policy.Source{ID: "app-guid-1"},
					Destination: policy.Destination{ID: "app-guid-3", Protocol: "tcp", Ports: policy.Ports{Start: 9090, End: 9090}},
				},
			}
			Expect(reconciler.Reconcile(nil, policies)).To(Succeed())

			key := ctrlclient.ObjectKey{Namespace: config.Namespace, Name: "c2c-app-guid-1"}
			created := &networkingv1.NetworkPolicy{}
			Expect(fakeClient.Get(context.Background(), key, created)).To(Succeed())

			Expect(reconciler.Reconcile(nil, policies)).To(Succeed())

			current := &networkingv1.NetworkPolicy{}
			Expect(fakeClient.Get(context.Background(), key, current)).To(Succeed())
			Expect(current.ResourceVersion).To(Equal(created.ResourceVersion))
		})

		It("aggregates multiple C2C policies for the same source and destination", func() {
			reconciler := reconciler.New(fakeClient, translator, config, logger)

			policies := []*policy.Policy{
				{
					Source: policy.Source{ID: "app-guid-1"},
					Destination: policy.Destination{
						ID:       "app-guid-2",
						Protocol: "tcp",
						Ports:    policy.Ports{Start: 8080, End: 8080},
					},
				},
				{
					Source: policy.Source{ID: "app-guid-1"},
					Destination: policy.Destination{
						ID:       "app-guid-2",
						Protocol: "udp",
						Ports:    policy.Ports{Start: 9000, End: 9090},
					},
				},
			}

			Expect(reconciler.Reconcile(nil, policies)).To(Succeed())

			netpols := networkingv1.NetworkPolicyList{}
			Expect(fakeClient.List(context.Background(), &netpols, ctrlclient.InNamespace(config.Namespace))).To(Succeed())
			Expect(netpols.Items).To(HaveLen(1))
			Expect(netpols.Items[0].Name).To(Equal("c2c-app-guid-1"))
			Expect(netpols.Items[0].Spec).To(Equal(networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"cloudfoundry.org/app-guid": "app-guid-1"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
				Egress: []networkingv1.NetworkPolicyEgressRule{
					{
						To: []networkingv1.NetworkPolicyPeer{
							{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"cloudfoundry.org/app-guid": "app-guid-2"}}},
						},
						Ports: []networkingv1.NetworkPolicyPort{
							{Protocol: ptr.To(corev1.ProtocolTCP), Port: new(intstr.FromInt32(8080)), EndPort: new(int32(8080))},
							{Protocol: ptr.To(corev1.ProtocolUDP), Port: new(intstr.FromInt32(9000)), EndPort: new(int32(9090))},
						},
					},
				},
			}))
		})

		It("creates separate egress rules for different C2C destinations", func() {
			reconciler := reconciler.New(fakeClient, translator, config, logger)

			policies := []*policy.Policy{
				{
					Source: policy.Source{ID: "app-guid-1"},
					Destination: policy.Destination{
						ID:       "app-guid-3",
						Protocol: "tcp",
						Ports:    policy.Ports{Start: 9090, End: 9090},
					},
				},
				{
					Source: policy.Source{ID: "app-guid-1"},
					Destination: policy.Destination{
						ID:       "app-guid-2",
						Protocol: "tcp",
						Ports:    policy.Ports{Start: 8080, End: 8080},
					},
				},
			}

			Expect(reconciler.Reconcile(nil, policies)).To(Succeed())

			netpols := networkingv1.NetworkPolicyList{}
			Expect(fakeClient.List(context.Background(), &netpols, ctrlclient.InNamespace(config.Namespace))).To(Succeed())
			Expect(netpols.Items).To(HaveLen(1))

			egress := netpols.Items[0].Spec.Egress
			Expect(egress).To(HaveLen(2))
			Expect(egress[0].To[0].PodSelector.MatchLabels).To(Equal(map[string]string{"cloudfoundry.org/app-guid": "app-guid-2"}))
			Expect(egress[1].To[0].PodSelector.MatchLabels).To(Equal(map[string]string{"cloudfoundry.org/app-guid": "app-guid-3"}))
		})
	})
})
