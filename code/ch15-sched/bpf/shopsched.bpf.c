// shopsched: a sched_ext scheduler with two queues. Tasks in the batch
// cgroup run only when nothing else wants a CPU, but at least once every
// 100 ms, because the kernel ejects a scheduler that starves a task.
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define SHOP_DSQ	1	/* everything not in batch: shop, nginx, sshd */
#define BATCH_DSQ	2
#define BATCH_SLICE	(2 * 1000 * 1000ULL)	/* 2 ms, in ns */
#define BATCH_MAX_WAIT	(100 * 1000 * 1000ULL)	/* 100 ms */
#define MAX_CPUS	64

long bpf_task_under_cgroup(struct task_struct *p, struct cgroup *anc) __ksym;

const volatile u64 batch_cgid;	/* set by the loader before loading */
const volatile bool stall_batch;	/* --stall: never run batch tasks */
const volatile bool no_preempt;	/* --no-preempt: the first version */
const volatile u64 shop_slice;	/* --shop-slice-ms; 0: SCX_SLICE_DFL */

u64 nr_shop, nr_batch, nr_rescue, nr_preempt;	/* the loader prints */
bool running_batch[MAX_CPUS];	/* what each CPU runs right now */
u64 batch_since;	/* batch queue waiting (or last served) since */
char exit_reason[128], exit_msg[256];

static bool is_batch(struct task_struct *p)
{
	struct cgroup *cg = bpf_cgroup_from_id(batch_cgid);
	bool batch = false;

	if (cg) {
		batch = bpf_task_under_cgroup(p, cg);
		bpf_cgroup_release(cg);
	}
	return batch;
}

// Pick a CPU (an idle one if there is one) but queue nothing here: the
// kernel's default would put the task straight on that CPU with a 20 ms
// slice, batch or not.
s32 BPF_STRUCT_OPS(shop_select_cpu, struct task_struct *p, s32 prev_cpu,
		   u64 wake_flags)
{
	bool idle;

	return scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &idle);
}

void BPF_STRUCT_OPS(shop_enqueue, struct task_struct *p, u64 enq_flags)
{
	if (is_batch(p)) {
		if (!scx_bpf_dsq_nr_queued(BATCH_DSQ))
			batch_since = scx_bpf_now();
		__sync_fetch_and_add(&nr_batch, 1);
		scx_bpf_dsq_insert(p, BATCH_DSQ, BATCH_SLICE, enq_flags);
	} else {
		s32 cpu = scx_bpf_task_cpu(p);	/* the one select_cpu chose */

		__sync_fetch_and_add(&nr_shop, 1);
		scx_bpf_dsq_insert(p, SHOP_DSQ, shop_slice ?: SCX_SLICE_DFL,
				   enq_flags);
		/* That CPU is busy with batch work: end its slice now. */
		if (!no_preempt && cpu >= 0 && cpu < MAX_CPUS &&
		    running_batch[cpu]) {
			__sync_fetch_and_add(&nr_preempt, 1);
			scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT);
		}
	}
}

// A task starts running on this CPU: remember whether it is batch work.
void BPF_STRUCT_OPS(shop_running, struct task_struct *p)
{
	u32 cpu = bpf_get_smp_processor_id();

	if (cpu < MAX_CPUS)
		running_batch[cpu] = is_batch(p);
}

// A CPU has nothing to run: give it the next task, shop queue first.
void BPF_STRUCT_OPS(shop_dispatch, s32 cpu, struct task_struct *prev)
{
	u64 now = scx_bpf_now();

	if (stall_batch) {
		scx_bpf_dsq_move_to_local(SHOP_DSQ);
		return;
	}
	if (now - batch_since > BATCH_MAX_WAIT &&
	    scx_bpf_dsq_move_to_local(BATCH_DSQ)) {
		batch_since = now;
		__sync_fetch_and_add(&nr_rescue, 1);
		return;
	}
	if (scx_bpf_dsq_move_to_local(SHOP_DSQ))
		return;
	if (scx_bpf_dsq_move_to_local(BATCH_DSQ))
		batch_since = now;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(shop_init)
{
	s32 ret = scx_bpf_create_dsq(SHOP_DSQ, -1);

	return ret ?: scx_bpf_create_dsq(BATCH_DSQ, -1);
}

// Called when we are unloaded or thrown out; keep the reason for the loader.
void BPF_STRUCT_OPS(shop_exit, struct scx_exit_info *ei)
{
	bpf_probe_read_kernel_str(exit_reason, sizeof(exit_reason), ei->reason);
	bpf_probe_read_kernel_str(exit_msg, sizeof(exit_msg), ei->msg);
}

SCX_OPS_DEFINE(shop_ops,
	       .select_cpu	= (void *)shop_select_cpu,
	       .enqueue		= (void *)shop_enqueue,
	       .dispatch	= (void *)shop_dispatch,
	       .running		= (void *)shop_running,
	       .init		= (void *)shop_init,
	       .exit		= (void *)shop_exit,
	       .timeout_ms	= 5000,
	       .name		= "shopsched");
