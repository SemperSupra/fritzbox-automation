"""Explicit dependency drift for administration and Mesh; synthetic maps only."""
import copy
import unittest
from test_diff_discovery_maps import base_map, differ, fp


class DependencyDrift(unittest.TestCase):
    def setUp(self):
        self.old = base_map()
        d = self.old['devices'][0]
        d['authDomains'] = [dict(id='auth:web', mechanism='session', transportRef='transport:web', secretMaterialIncluded=False),
                            dict(id='auth:other', mechanism='basic', transportRef='transport:other', secretMaterialIncluded=False)]
        d['transports'] = [dict(id='transport:web', protocol='https', port=443, authDomainRef='auth:web', evidenceState='verified-read', sensitiveValuesIncluded=False),
                           dict(id='transport:other', protocol='tr064', port=49000, authDomainRef='auth:other', evidenceState='verified-read', sensitiveValuesIncluded=False)]
        r = d['resources'][0]
        r['readSurfaces'][0]['authDomainRef'] = 'auth:web'
        r['readSurfaces'][1]['authDomainRef'] = 'auth:other'
        r['verifiedTransitions'] = [dict(id='transition:dns', stateMachineRef='machine:dns', actuatorRef='actuator:dns', verificationSurfaceRefs=[], rollbackVerified=True, evidenceState='verified-actuator', mutationAuthorization='inspect-plan-only', evidenceRefs=['evidence:old'])]

    def compare(self, change, expected):
        new = copy.deepcopy(self.old)
        change(new['devices'][0], new['devices'][0]['resources'][0])
        before = copy.deepcopy(new)
        result = differ.diff_maps(self.old, new)
        self.assertEqual(new, before)
        self.assertEqual(result, differ.diff_maps(self.old, new))
        actual = {x['capabilityId']: x['triggeringRefs'] for x in result['revalidationRequirements']}
        self.assertEqual(actual, expected)
        self.assertTrue(all(x['recommendedMutationAuthorization'] == 'revalidation-required' for x in result['revalidationRequirements']))

    def test_auth_mechanism_change(self):
        self.compare(lambda d,r: d['authDomains'][0].update(mechanism='changed'),
                     {'actuator:dns':['auth:web'], 'transition:dns':['auth:web']})

    def test_transport_change_with_cycle(self):
        self.compare(lambda d,r: d['transports'][0].update(port=8443),
                     {'actuator:dns':['transport:web'], 'transition:dns':['transport:web']})

    def test_removed_auth(self):
        self.compare(lambda d,r: d['authDomains'].pop(0),
                     {'actuator:dns':['auth:web'], 'transition:dns':['auth:web']})

    def test_removed_transport(self):
        self.compare(lambda d,r: d['transports'].pop(0),
                     {'actuator:dns':['transport:web'], 'transition:dns':['transport:web']})

    def test_transitive_verification_surface_change(self):
        self.compare(lambda d,r: r['readSurfaces'][0].update(responseSchemaFingerprint=fp('dns.schema','4')),
                     {'actuator:dns':['surface:dns'], 'transition:dns':['surface:dns']})

    def test_own_actuator_change(self):
        self.compare(lambda d,r: r['candidateActuators'][0].update(dangerous=True),
                     {'actuator:dns':['actuator:dns'], 'transition:dns':['actuator:dns']})

    def test_own_transition_change(self):
        self.compare(lambda d,r: r['verifiedTransitions'][0].update(rollbackVerified=False),
                     {'transition:dns':['transition:dns']})

    def test_unrelated_domain_stays_scoped(self):
        self.compare(lambda d,r: d['authDomains'][1].update(mechanism='changed'),
                     {'actuator:status-unrelated':['auth:other']})

    def test_evidence_noise_and_cycles(self):
        self.compare(lambda d,r: d['authDomains'][0].update(evidenceRefs=['evidence:new']), {})

    def test_cross_device_verification_identity_drift(self):
        source = self.old['devices'][0]
        surface = source['resources'][0]['readSurfaces'].pop(0)
        other = copy.deepcopy(source)
        other.update(id='device:mesh-member', authDomains=[], transports=[], resources=[dict(id='resource:member-state', kind='mesh-state', readSurfaces=[surface], candidateActuators=[], verifiedTransitions=[], diagnostics=[], drift={'status':'unchanged'})])
        self.old['devices'].append(other)
        new = copy.deepcopy(self.old)
        new['devices'][1]['identityFingerprint'] = fp('device.identity','7')
        result = differ.diff_maps(self.old, new)
        self.assertEqual({x['capabilityId']:x['triggeringRefs'] for x in result['revalidationRequirements']},
                         {'actuator:dns':['device:mesh-member'], 'transition:dns':['device:mesh-member']})


if __name__ == '__main__':
    unittest.main(verbosity=2)
