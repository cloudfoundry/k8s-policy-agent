package agent_test

import (
	"context"
	"io"
	"time"

	"code.cloudfoundry.org/k8s-policy-agent/internal/agent"
	"code.cloudfoundry.org/k8s-policy-agent/internal/agent/agentfakes"
	"code.cloudfoundry.org/k8s-policy-agent/internal/cni"
	agentconfig "code.cloudfoundry.org/k8s-policy-agent/internal/config"
	"code.cloudfoundry.org/k8s-policy-agent/internal/reconciler"

	policy "code.cloudfoundry.org/policy_client"

	"code.cloudfoundry.org/lager/v3"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/client-go/kubernetes/scheme"

	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	ctrlmanager "sigs.k8s.io/controller-runtime/pkg/manager"
)

func init() {
	utilruntime.Must(ciliumv2.AddToScheme(scheme.Scheme))
}

var _ = Describe("Agent", func() {
	var (
		logger lager.Logger
		config *agentconfig.Config

		ctx                context.Context
		cancel             context.CancelFunc
		policyAgent        ctrlmanager.Runnable
		fakePolicyClient   *agentfakes.FakePolicyServerClient
		fakeReconciler     reconciler.Reconciler
		fakeClient         ctrlclient.Client
		fakeRuntimeManager *agentfakes.FakeRuntimeManager
		translator         cni.Translator
	)

	BeforeEach(func() {
		logger = lager.NewLogger("reconciler-test")
		logger.RegisterSink(lager.NewWriterSink(io.Discard, lager.DEBUG))

		config = &agentconfig.Config{
			Namespace:      "default",
			CNI:            "cilium",
			PollInterval:   1 * time.Second,
			EnableASGs:     true,
			EnablePolicies: true,
		}

		fakePolicyClient = &agentfakes.FakePolicyServerClient{}
		fakeClient = fake.NewFakeClient()

		translator = cni.NewTranslator(config.CNI, config.Namespace)

		fakeRuntimeManager = &agentfakes.FakeRuntimeManager{}
		fakeRuntimeManager.KubernetesClientReturns(fakeClient)
		fakeRuntimeManager.TranslatorReturns(translator)

		fakeReconciler = reconciler.New(fakeClient, translator, config, logger)
		ctx, cancel = context.WithCancel(context.Background())
	})

	AfterEach(func() {
		cancel()
	})

	Describe("Start", func() {
		BeforeEach(func() {
			fakePolicyClient.GetPoliciesReturns([]*policy.Policy{
				{
					Source: policy.Source{ID: "app-guid-1"},
					Destination: policy.Destination{
						ID:       "app-guid-2",
						Protocol: "tcp",
						Ports:    policy.Ports{Start: 8080, End: 8080},
					},
				},
			}, nil)
			fakePolicyClient.GetSecurityGroupsForSpaceReturns([]policy.SecurityGroup{
				{
					Guid: "test-sg-guid-123",
					Name: "test-sg-name",
					Rules: policy.SecurityGroupRules{
						{
							Protocol:    "tcp",
							Destination: "1.1.1.1/32",
							Ports:       "80",
						},
					},
					StagingDefault: true,
				},
			}, nil)
			testPod := &corev1.Pod{
				Name:      "test-pod",
				Namespace: config.Namespace,
				Labels: map[string]string{
					"cloudfoundry.org/space-guid": "test-space-guid-123",
				},
			}
			Expect(fakeClient.Create(context.Background(), testPod)).To(Succeed())
		})

		runAgent := func(expectedASGPolicies, expectedC2CPolicies int) {
			policyAgent = agent.New(fakeClient, fakePolicyClient, fakeReconciler, config, logger)

			agentDone := make(chan struct{})
			go func() {
				defer GinkgoRecover()

				Expect(policyAgent.Start(ctx)).To(Succeed())
				close(agentDone)
			}()

			Eventually(func(g Gomega) {
				cnps := &ciliumv2.CiliumNetworkPolicyList{}
				g.Expect(fakeClient.List(context.Background(), cnps, ctrlclient.InNamespace(config.Namespace))).To(Succeed())
				g.Expect(cnps.Items).To(HaveLen(expectedASGPolicies))

				netpols := &networkingv1.NetworkPolicyList{}
				g.Expect(fakeClient.List(context.Background(), netpols, ctrlclient.InNamespace(config.Namespace))).To(Succeed())
				g.Expect(netpols.Items).To(HaveLen(expectedC2CPolicies))
			}).Should(Succeed())

			cancel()
			<-agentDone
		}

		It("processes security groups and C2C policies", func() {
			runAgent(1, 1)

			Expect(fakePolicyClient.GetPoliciesCallCount()).To(BeNumerically(">", 0))
			Expect(fakePolicyClient.GetSecurityGroupsForSpaceCallCount()).To(BeNumerically(">", 0))
		})

		It("neither fetches nor keeps security groups when ASGs are disabled", func() {
			config.EnableASGs = false
			Expect(fakeClient.Create(context.Background(), &ciliumv2.CiliumNetworkPolicy{
				Name:      "test-sg-guid-123",
				Namespace: config.Namespace,
				Labels:    map[string]string{"app": "policy-agent"},
			})).To(Succeed())

			runAgent(0, 1)

			Expect(fakePolicyClient.GetSecurityGroupsForSpaceCallCount()).To(Equal(0))
		})

		It("neither fetches nor keeps C2C policies when policies are disabled", func() {
			config.EnablePolicies = false
			Expect(fakeClient.Create(context.Background(), &networkingv1.NetworkPolicy{
				Name:      "c2c-app-guid-1",
				Namespace: config.Namespace,
				Labels:    map[string]string{"app": "policy-agent"},
			})).To(Succeed())

			runAgent(1, 0)

			Expect(fakePolicyClient.GetPoliciesCallCount()).To(Equal(0))
		})
	})
})
