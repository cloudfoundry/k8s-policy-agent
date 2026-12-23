package reconciler

import (
	"context"
	"errors"
	"fmt"

	"code.cloudfoundry.org/k8s-policy-agent/internal/cni"
	"code.cloudfoundry.org/k8s-policy-agent/internal/config"
	"code.cloudfoundry.org/k8s-policy-agent/internal/types"

	"code.cloudfoundry.org/lager/v3"
	policy "code.cloudfoundry.org/policy_client"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type networkPolicyReconciler struct {
	k8sclient  client.Client
	config     *config.Config
	logger     lager.Logger
	translator cni.Translator
}

type Reconciler interface {
	Reconcile(securityGroups []policy.SecurityGroup, policies []*policy.Policy) error
}

func New(k8sclient client.Client, translator cni.Translator, config *config.Config, logger lager.Logger) Reconciler {
	return &networkPolicyReconciler{
		k8sclient:  k8sclient,
		config:     config,
		logger:     logger,
		translator: translator,
	}
}

func (r *networkPolicyReconciler) Reconcile(securityGroups []policy.SecurityGroup, policies []*policy.Policy) error {
	return errors.Join(
		r.reconcile(&networkingv1.NetworkPolicyList{}, c2cPolicies(r.config.Namespace, policies), equalNetworkPolicies),
		r.reconcile(r.translator.GetListType(), r.asgPolicies(securityGroups), r.translator.Equals),
	)
}

func (r *networkPolicyReconciler) asgPolicies(securityGroups []policy.SecurityGroup) []client.Object {
	netpols := make([]client.Object, 0, len(securityGroups))
	for _, asg := range securityGroups {
		netpol, err := r.translator.TranslateASG(asg)
		if err != nil {
			r.logger.Error("not able to translate ASG", err, lager.Data{"asg_name": asg.Name})
			continue
		}
		netpols = append(netpols, netpol)
	}
	return netpols
}

func (r *networkPolicyReconciler) reconcile(existing client.ObjectList, desired []client.Object, equals func(a, b client.Object) bool) error {
	desiredNames := map[string]struct{}{}
	for _, netpol := range desired {
		desiredNames[netpol.GetName()] = struct{}{}
	}

	if err := r.removeObsoleteNetworkPolicies(existing, desiredNames); err != nil {
		r.logger.Error("failed to remove obsolete network policies", err)
		return err
	}

	for _, netpol := range desired {
		if err := r.createOrUpdateNetworkPolicy(netpol, equals); err != nil {
			r.logger.Error("failed to create/update network policy", err, lager.Data{"policy_name": netpol.GetName()})
			return err
		}
	}

	return nil
}

func (r *networkPolicyReconciler) removeObsoleteNetworkPolicies(policies client.ObjectList, desiredNames map[string]struct{}) error {
	if err := r.k8sclient.List(context.Background(), policies, &client.ListOptions{
		Namespace:     r.config.Namespace,
		LabelSelector: labels.SelectorFromValidatedSet(map[string]string{types.NetworkPoliciesAppLabelKey: types.NetworkPoliciesAppLabelValue}),
	}); err != nil {
		r.logger.Error("failed to list NetworkPolicies", err)
		return err
	}

	return meta.EachListItem(policies, func(obj runtime.Object) error {
		accessor, err := meta.Accessor(obj)
		if err != nil {
			return fmt.Errorf("failed to cast object to client.Object: %w", err)
		}

		if _, exists := desiredNames[accessor.GetName()]; !exists {
			err := r.k8sclient.Delete(context.Background(), accessor.(client.Object))
			if err != nil {
				r.logger.Error("failed to delete obsolete NetworkPolicy", err, lager.Data{"policy_name": accessor.GetName()})
				return err
			}
			r.logger.Info("deleted obsolete NetworkPolicy", lager.Data{"policy_name": accessor.GetName()})
		}

		return nil
	})
}

func (r *networkPolicyReconciler) createOrUpdateNetworkPolicy(obj client.Object, equals func(a, b client.Object) bool) error {
	existing := obj.DeepCopyObject().(client.Object)
	if err := r.k8sclient.Get(context.Background(), client.ObjectKeyFromObject(obj), existing); err != nil {
		if !apierrors.IsNotFound(err) {
			r.logger.Error("failed to get existing NetworkPolicy", err)
			return err
		}

		if err := r.k8sclient.Create(context.Background(), obj); err != nil {
			r.logger.Error("failed to create NetworkPolicy", err)
			return err
		}

		r.logger.Info("created NetworkPolicy", lager.Data{"policy_name": obj.GetName()})
		return nil
	}

	obj.SetResourceVersion(existing.GetResourceVersion())

	if equals(existing, obj) {
		r.logger.Debug("unchanged NetworkPolicy, no update necessary", lager.Data{"policy_name": obj.GetName()})
		return nil
	}

	if err := r.k8sclient.Update(context.Background(), obj); err != nil {
		r.logger.Error("failed to update NetworkPolicy", err)
		return err
	}

	r.logger.Debug("updated NetworkPolicy", lager.Data{"policy_name": obj.GetName()})
	return nil
}
