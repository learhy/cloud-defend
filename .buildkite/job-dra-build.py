# Create a dynamic pipeline for DRA workflows jobs
#
# These job are similar to regular CI jobs, with two differences:
#   1. A `WORKFLOW` env is set in build steps, which will cause the build steps to build with snapshot/staging file names
#   2. The publish step is run as the last step, which will write artifacts to the DRA output location
#
# This script makes these changes to the normal pipeline, and prints the resulting yaml to stdout.

import os
import sys
import yaml


def append_build_workflow_env(yml):
    # Find the build steps, and add WORKFLOW env to it
    workflow = os.environ['WORKFLOW']

    steps = yml['steps']
    build_steps_found = False
    for step in steps:
        if 'command' in step and './.buildkite/scripts/build.sh' in step['command']:
            build_steps_found = True
            if 'env' in step:
                step['env']['WORKFLOW'] = workflow
            else:
                step['env'] = {'WORKFLOW': workflow}

    if not build_steps_found:
        raise Exception("No build step was found in the pipeline")


def append_publish(yml):
    # Add a wait and publish step as the last steps of the pipeline
    publish_step = {'label': ':rocket: Publishing DRA artifacts',
               'key': 'publish',
               'command': './.buildkite/scripts/publish.sh',
               'env': {'WORKFLOW': os.environ['WORKFLOW']},
               'agents': {'provider': 'gcp'},
              }

    steps = yml['steps']
    steps.append('wait')
    steps.append(publish_step)


def modify_pipeline(yml):
    # Make the changes required to convert the normal pipeline to a DRA
    # publishing pipeline.
    append_build_workflow_env(yml)
    append_publish(yml)
    return yml


if __name__ == '__main__':
    if not 'WORKFLOW' in os.environ:
        sys.stderr.write("\"WORKFLOW\" must be set!\n")
        exit(1)

    with open('.buildkite/pipeline.yml', 'r') as file:
        pipeline = yaml.safe_load(file)
    try:
        modify_pipeline(pipeline)
    except Exception as ex:
        sys.stderr.write("Something has gone wrong generating dynamic pipeline:\n")
        sys.stderr.write(f"\t{str(ex)}\n")
        sys.stderr.write("No pipeline has been generated\n")
        sys.exit(1)
    else:
        yaml.dump(pipeline, sys.stdout)
