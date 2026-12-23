package reconciler

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"code.cloudfoundry.org/k8s-policy-agent/internal/types"

	policy "code.cloudfoundry.org/policy_client"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const appGUIDLabelKey = "cloudfoundry.org/app-guid"

func c2cPolicies(namespace string, policies []*policy.Policy) []client.Object {
	destinationsBySource := map[string]map[string][]policy.Destination{}
	for _, p := range policies {
		if destinationsBySource[p.Source.ID] == nil {
			destinationsBySource[p.Source.ID] = map[string][]policy.Destination{}
		}
		destinationsBySource[p.Source.ID][p.Destination.ID] = append(destinationsBySource[p.Source.ID][p.Destination.ID], p.Destination)
	}

	netpols := make([]client.Object, 0, len(destinationsBySource))
	for sourceID, destinations := range destinationsBySource {
		netpols = append(netpols, c2cPolicy(namespace, sourceID, destinations))
	}
	return netpols
}

func c2cPolicy(namespace, sourceID string, destinations map[string][]policy.Destination) *networkingv1.NetworkPolicy {
	egress := []networkingv1.NetworkPolicyEgressRule{}
	for _, destinationID := range slices.Sorted(maps.Keys(destinations)) {
		ports := []networkingv1.NetworkPolicyPort{}
		for _, destination := range destinations[destinationID] {
			ports = append(ports, networkingv1.NetworkPolicyPort{
				Protocol: new(corev1.Protocol(strings.ToUpper(destination.Protocol))),
				Port:     new(intstr.FromInt32(int32(destination.Ports.Start))),
				EndPort:  new(int32(destination.Ports.End)),
			})
		}

		egress = append(egress, networkingv1.NetworkPolicyEgressRule{
			To:    []networkingv1.NetworkPolicyPeer{{PodSelector: appSelector(destinationID)}},
			Ports: ports,
		})
	}

	return &networkingv1.NetworkPolicy{
		Name:      fmt.Sprintf("c2c-%s", sourceID),
		Namespace: namespace,
		Labels: map[string]string{
			types.NetworkPoliciesAppLabelKey: types.NetworkPoliciesAppLabelValue,
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: *appSelector(sourceID),
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress:      egress,
		},
	}
}

func appSelector(appGUID string) *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchLabels: map[string]string{appGUIDLabelKey: appGUID}}
}

func equalNetworkPolicies(a, b client.Object) bool {
	return apiequality.Semantic.DeepEqual(a.(*networkingv1.NetworkPolicy).Spec, b.(*networkingv1.NetworkPolicy).Spec)
}
