import unittest
from dataclasses import replace
from datetime import timedelta
from test_protocol import cp, offer, NOW
from twilight import agree_epoch, Decision

class WitnessSelectionTests(unittest.TestCase):
    def test_falls_back_across_arbitrary_witness_gap(self):
        checkpoints=[cp(i, f'r{i}') for i in (4,5,6)]
        result=agree_epoch(checkpoints,offer(*checkpoints),NOW,evidence_ready=lambda c:c.epoch==4)
        self.assertEqual(result.decision,Decision.AGREED)
        self.assertEqual(result.checkpoint,checkpoints[0])

    def test_selects_newest_ready_regardless_of_input_order(self):
        checkpoints=[cp(i,f'r{i}') for i in (6,4,5)]
        result=agree_epoch(iter(checkpoints),offer(*checkpoints),NOW,evidence_ready=lambda c:c.epoch in (4,5))
        self.assertEqual(result.checkpoint.epoch,5)

    def test_missing_is_distinct_and_has_no_checkpoint(self):
        c=cp(5,'r5');result=agree_epoch([c],offer(c),NOW,evidence_ready=lambda _:False)
        self.assertEqual(result.decision,Decision.MISSING_WITNESS)
        self.assertIsNone(result.checkpoint)

    def test_no_common_precedes_readiness(self):
        def forbidden(_):self.fail('readiness must not be evaluated')
        c=cp(4,'r4');result=agree_epoch([c],offer(cp(5,'r5')),NOW,evidence_ready=forbidden)
        self.assertEqual(result.decision,Decision.NO_COMMON_EPOCH)

    def test_stale_precedes_readiness(self):
        def forbidden(_):self.fail('readiness must not be evaluated')
        c=cp(4,'r4',age_hours=30)
        self.assertEqual(agree_epoch([c],offer(c),NOW,evidence_ready=forbidden).decision,Decision.UNKNOWN_STALE)

    def test_conflicting_unready_root_is_not_hidden(self):
        c=cp(5,'r5');other=cp(5,'different')
        result=agree_epoch([c,other],offer(c),NOW,evidence_ready=lambda x:x.root=='r5')
        self.assertEqual(result.decision,Decision.FORK_DETECTED)

    def test_expired_offer_precedes_readiness(self):
        def forbidden(_):self.fail('readiness must not be evaluated')
        c=cp(5,'r5')
        result=agree_epoch([c],offer(c),NOW+timedelta(hours=1),evidence_ready=forbidden)
        self.assertEqual(result.decision,Decision.OFFER_EXPIRED)

    def test_callback_failure_propagates_without_agreement(self):
        def broken(_):raise OSError('evidence store unavailable')
        c=cp(5,'r5')
        with self.assertRaises(OSError):agree_epoch([c],offer(c),NOW,evidence_ready=broken)

    def test_ready_stale_state_cannot_replace_unready_fresh_state(self):
        old=cp(4,'r4',age_hours=30);new=cp(5,'r5')
        result=agree_epoch([old,new],offer(old,new),NOW,evidence_ready=lambda c:c==old)
        self.assertEqual(result.decision,Decision.MISSING_WITNESS)

    def test_legacy_call_asserts_all_input_evidence_ready(self):
        c=cp(5,'r5')
        self.assertEqual(agree_epoch([c],offer(c),NOW),agree_epoch([c],offer(c),NOW,evidence_ready=lambda _:True))

    def test_kernel_matches_consecutive_history_model_at_boundaries(self):
        import sys
        from pathlib import Path
        sys.path.insert(0,str(Path(__file__).parents[1]/'evaluation'))
        from historical_witnesses import usable_epoch
        for h in (-30,-25,-24,-10,-7,-1,0):
            for v in (-30,-25,-24,-10,-7,-1,0):
                for k in (1,4,24):
                    for m in sorted({1,min(4,k),k}):
                        for age in (6,24):
                            holder=[cp(100+e,f'r{e}',age_hours=-e) for e in range(h-k+1,h+1)]
                            verifier=[cp(100+e,f'r{e}',age_hours=-e) for e in range(v-k+1,v+1)]
                            from twilight import FreshnessPolicy
                            o=replace(offer(*verifier),policy=FreshnessPolicy(timedelta(hours=age)))
                            result=agree_epoch(holder,o,NOW,evidence_ready=lambda c:c.epoch-100>=h-m+1)
                            expected=usable_epoch(h,v,k,m,age)
                            self.assertEqual(None if result.checkpoint is None else result.checkpoint.epoch-100,expected)
                            if expected is None:
                                common=set(range(h-k+1,h+1)) & set(range(v-k+1,v+1))
                                reason=Decision.NO_COMMON_EPOCH if not common else Decision.UNKNOWN_STALE if -max(common)>age else Decision.MISSING_WITNESS
                                self.assertEqual(result.decision,reason)
